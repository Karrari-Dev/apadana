package journal

import (
	"context"
	"errors"
	"math"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

func counterCompletionFixture(t *testing.T) (*Store, command.Command, CounterBinding) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	c := peerCommand(t)
	requirePeerReserved(t, s, c)
	requirePeerComplete(t, s, c)
	b := CounterBinding{Lifetime: testLifetime, NodeID: testNode, UserID: otherNode, ResourceID: c.ResourceID, Generation: c.Generation, Protocol: "wireguard"}
	if err := s.RegisterCounter(context.Background(), b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}); err != nil {
		t.Fatal("register zero baseline")
	}
	remove := peerRemove(t, c)
	requirePeerReserved(t, s, remove)
	if err := s.BindCounterCommand(context.Background(), remove, peerIdentity, b); err != nil {
		t.Fatal("bind original removal lifetime")
	}
	return s, remove, b
}

func TestCounterCompletionAtomicTerminalReceiptAndFrozenFlight(t *testing.T) {
	s, c, b := counterCompletionFixture(t)
	ctx := context.Background()
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 280}}); err != nil {
		t.Fatal("sample before removal")
	}
	old, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(old) != 1 {
		t.Fatal("freeze old flight")
	}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 160, DownloadBytes: 300}}); err != nil {
		t.Fatal("observed final sample")
	}
	receipt, err := s.CompletePeerAndCounter(ctx, c, peerIdentity, b)
	if err != nil {
		t.Fatal("atomic close")
	}
	terminal, err := s.CheckCounterBinding(ctx, b)
	if err != nil || !terminal {
		t.Fatal("terminal not committed")
	}
	view, err := s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || view.Binding.State != "retired" || view.Reservation.Receipt == nil {
		t.Fatal("peer receipt/retirement not committed")
	}
	frames, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 || frames[0] != old[0] {
		t.Fatal("terminal replaced frozen flight")
	}
	if err := s.AcknowledgeCounterBatch(ctx, []accounting.Sample{old[0].Sample}); err != nil {
		t.Fatal("old ack")
	}
	final, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(final) != 1 || !final[0].Sample.Terminal || final[0].Sample.Sequence != 4 || final[0].Sample.UploadBytes != 160 || final[0].Sample.DownloadBytes != 300 {
		t.Fatal("final cumulative terminal lost")
	}
	again, err := s.CompletePeerAndCounter(ctx, c, peerIdentity, b)
	if err != nil || again.CommandID != receipt.CommandID {
		t.Fatal("exact receipt replay")
	}
	replay, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(replay) != 1 || replay[0] != final[0] {
		t.Fatal("replayed receipt changed counter")
	}
}

func TestCounterCompletionRollbackAndRetry(t *testing.T) {
	s, c, b := counterCompletionFixture(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`CREATE TRIGGER reject_terminal BEFORE UPDATE OF latest_terminal ON counter_spool WHEN NEW.latest_terminal=1 BEGIN SELECT RAISE(ABORT,'synthetic close failure');END`); err != nil {
		t.Fatal("install synthetic fault")
	}
	if _, err := s.CompletePeerAndCounter(ctx, c, peerIdentity, b); err == nil {
		t.Fatal("fault not returned")
	}
	terminal, err := s.CheckCounterBinding(ctx, b)
	if err != nil || terminal {
		t.Fatal("counter partially closed")
	}
	view, err := s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || view.Reservation.Receipt != nil || view.Binding.State != "active" {
		t.Fatal("receipt/retirement escaped rollback")
	}
	if _, err := s.db.Exec(`DROP TRIGGER reject_terminal`); err != nil {
		t.Fatal("clear fault")
	}
	if _, err := s.CompletePeerAndCounter(ctx, c, peerIdentity, b); err != nil {
		t.Fatal("reconciled retry")
	}
}

func TestCounterCompletionRejectsMissingWrongBindingAndLegacyReceipt(t *testing.T) {
	for _, mode := range []string{"missing", "wrong_user", "wrong_resource", "wrong_generation", "wrong_node", "wrong_protocol", "legacy_receipt_without_terminal", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			s, c, b := counterCompletionFixture(t)
			ctx := context.Background()
			switch mode {
			case "missing":
				b.Lifetime = "77777777-7777-4777-8777-777777777777"
			case "wrong_user":
				b.UserID = c.ID
			case "wrong_resource":
				b.ResourceID = c.ID
			case "wrong_generation":
				b.Generation++
			case "wrong_node":
				b.NodeID = otherNode
			case "wrong_protocol":
				b.Protocol = "openvpn"
			case "legacy_receipt_without_terminal":
				if _, err := s.CompletePeer(ctx, c, peerIdentity); err != nil {
					t.Fatal("legacy fixture receipt")
				}
			case "overflow":
				if _, err := s.db.Exec(`UPDATE counter_spool SET latest_sequence=?,ready_order=1`, int64(math.MaxInt64)); err != nil {
					t.Fatal("synthetic exhausted sequence")
				}
			}
			if _, err := s.CompletePeerAndCounter(ctx, c, peerIdentity, b); err == nil {
				t.Fatal("invalid accounting lifecycle completed")
			}
		})
	}
}

func TestCounterBindingCheckValidation(t *testing.T) {
	s, _, b := counterCompletionFixture(t)
	var absent *Store
	if _, err := absent.CheckCounterBinding(context.Background(), b); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("nil store")
	}
	if _, err := s.CheckCounterBinding(nil, b); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("nil context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.CheckCounterBinding(ctx, b); !errors.Is(err, context.Canceled) {
		t.Fatal("context lost")
	}
	if err := s.Close(); err != nil {
		t.Fatal("close")
	}
	if _, err := s.CheckCounterBinding(context.Background(), b); !errors.Is(err, ErrClosed) {
		t.Fatal("closed store")
	}
}

func TestCounterCompletionRejectsStaleEpochAndPreservesCurrent(t *testing.T) {
	s, c, old := counterCompletionFixture(t)
	ctx := context.Background()
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: old.Lifetime, Terminal: true}}); err != nil {
		t.Fatal("terminal old epoch")
	}
	current := old
	current.Lifetime = "77777777-7777-4777-8777-777777777777"
	if err := s.RegisterCounter(ctx, current, accounting.Sample{Lifetime: current.Lifetime, Sequence: 1}); err != nil {
		t.Fatal("explicit current epoch")
	}
	if _, err := s.CompletePeerAndCounter(ctx, c, peerIdentity, old); !errors.Is(err, ErrConflict) {
		t.Fatal("stale terminal epoch retired current peer")
	}
	view, err := s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || view.Reservation.Receipt != nil || view.Binding.State != "active" {
		t.Fatal("stale completion escaped transaction rollback")
	}
	if terminal, err := s.CheckCounterBinding(ctx, current); err != nil || terminal {
		t.Fatal("current epoch changed")
	}
	fresh := c
	fresh.ID = "66666666-6666-4666-8666-666666666666"
	fresh.Revision++
	requirePeerReserved(t, s, fresh)
	if err := s.BindCounterCommand(ctx, fresh, peerIdentity, current); err != nil {
		t.Fatal("bind fresh current command")
	}
	if _, err := s.CompletePeerAndCounter(ctx, fresh, peerIdentity, current); err != nil {
		t.Fatal("current epoch could not complete")
	}
}

func TestCounterCommandAssociationIsImmutableAndNeverBackfilled(t *testing.T) {
	s, c, b := counterCompletionFixture(t)
	ctx := context.Background()
	if terminal, err := s.CheckCounterCommand(ctx, c, peerIdentity, b); err != nil || terminal {
		t.Fatal("pending exact association missing")
	}
	var before, after int64
	if err := s.db.QueryRow(`SELECT total_changes()`).Scan(&before); err != nil {
		t.Fatal("changes before")
	}
	if err := s.BindCounterCommand(ctx, c, peerIdentity, b); err != nil {
		t.Fatal("exact association retry")
	}
	if err := s.db.QueryRow(`SELECT total_changes()`).Scan(&after); err != nil || before != after {
		t.Fatal("exact association retry wrote")
	}
	legacy := peerCommand(t)
	if err := s.BindCounterCommand(ctx, legacy, peerIdentity, b); !errors.Is(err, ErrConflict) {
		t.Fatal("completed legacy receipt was backfilled")
	}
	if _, err := s.CheckCounterCommand(ctx, legacy, peerIdentity, b); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy receipt invented association")
	}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, Terminal: true}}); err != nil {
		t.Fatal("old terminal")
	}
	current := b
	current.Lifetime = "77777777-7777-4777-8777-777777777777"
	if err := s.RegisterCounter(ctx, current, accounting.Sample{Lifetime: current.Lifetime, Sequence: 1}); err != nil {
		t.Fatal("new epoch")
	}
	if err := s.BindCounterCommand(ctx, c, peerIdentity, current); !errors.Is(err, ErrConflict) {
		t.Fatal("pending command switched epoch")
	}
	if _, err := s.CheckCounterCommand(ctx, c, peerIdentity, current); !errors.Is(err, ErrConflict) {
		t.Fatal("pending check switched epoch")
	}
}

func TestCounterCommandAssociationValidation(t *testing.T) {
	s, c, b := counterCompletionFixture(t)
	ctx := context.Background()
	var absent *Store
	if err := absent.BindCounterCommand(ctx, c, peerIdentity, b); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("nil bind store")
	}
	if _, err := absent.CheckCounterCommand(ctx, c, peerIdentity, b); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("nil check store")
	}
	if err := s.BindCounterCommand(nil, c, peerIdentity, b); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("nil bind context")
	}
	if _, err := s.CheckCounterCommand(nil, c, peerIdentity, b); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("nil check context")
	}
	if err := s.BindCounterCommand(ctx, c, [32]byte{}, b); err == nil {
		t.Fatal("invalid stamp accepted")
	}
	bad := b
	bad.UserID = c.ID
	if err := s.BindCounterCommand(ctx, c, peerIdentity, bad); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong user association")
	}
	if err := s.Close(); err != nil {
		t.Fatal("close")
	}
	if err := s.BindCounterCommand(ctx, c, peerIdentity, b); !errors.Is(err, ErrClosed) {
		t.Fatal("closed bind")
	}
	if _, err := s.CheckCounterCommand(ctx, c, peerIdentity, b); !errors.Is(err, ErrClosed) {
		t.Fatal("closed check")
	}
}
