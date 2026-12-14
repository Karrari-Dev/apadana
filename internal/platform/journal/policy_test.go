package journal

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const policyEpoch = "61616161-6161-4161-8161-616161616161"

func policyFixture(t *testing.T) (*Store, command.Command, CounterBinding, wgpolicy.Snapshot) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	c := peerCommand(t)
	requirePeerReserved(t, s, c)
	b := CounterBinding{Lifetime: testLifetime, NodeID: testNode, UserID: otherNode, ResourceID: c.ResourceID, Generation: 1, Protocol: "wireguard"}
	if e := s.RegisterCounter(context.Background(), b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}); e != nil {
		t.Fatal(e)
	}
	if e := s.BindCounterCommand(context.Background(), c, peerIdentity, b); e != nil {
		t.Fatal(e)
	}
	spec := wgpolicy.Spec{Version: 1, UserID: b.UserID, NodeID: b.NodeID, ResourceID: b.ResourceID, Generation: 1, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: policyEpoch, ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1}
	p, e := wgpolicy.New(spec)
	if e != nil {
		t.Fatal(e)
	}

	c = policyCommandFixture(t, s, c, p)
	return s, c, b, p
}
func policyCommandFixture(t *testing.T, s *Store, c command.Command, p wgpolicy.Snapshot) command.Command {
	t.Helper()
	var m map[string]json.RawMessage
	if json.Unmarshal(c.Payload, &m) != nil {
		t.Fatal("fixture payload")
	}
	m["kind"] = json.RawMessage(`"wireguard.peer.v2"`)
	m["policy"] = p.Canonical()
	c.Payload, _ = json.Marshal(m)
	c, d, e := command.Canonicalize(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec(`UPDATE inbox SET digest=? WHERE command_id=?`, d, c.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec(`UPDATE resource_highwater SET digest=? WHERE command_id=?`, d, c.ID); e != nil {
		t.Fatal(e)
	}
	return c
}

func policyNextFixture(t *testing.T, s *Store, old command.Command, p wgpolicy.Snapshot) command.Command {
	t.Helper()
	c := old
	c.ID = "81818181-8181-4181-8181-818181818181"
	if old.ID == c.ID {
		c.ID = "91919191-9191-4191-8191-919191919191"
	}
	c.Revision++
	var payload map[string]json.RawMessage
	_ = json.Unmarshal(c.Payload, &payload)
	payload["policy"] = p.Canonical()
	c.Payload, _ = json.Marshal(payload)
	c, d, e := command.Canonicalize(c)
	if e != nil {
		t.Fatal(e)
	}
	tx, e := s.db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO inbox(command_id,resource_id,generation,revision,operation,digest,state) VALUES(?,?,?,?,?,?,'pending')`, []any{c.ID, c.ResourceID, c.Generation, c.Revision, c.Operation, d}},
		{`UPDATE inbox SET state='superseded' WHERE command_id=?`, []any{old.ID}},
		{`UPDATE resource_highwater SET command_id=?,revision=?,digest=? WHERE resource_id=?`, []any{c.ID, c.Revision, d, c.ResourceID}},
		{`INSERT INTO peer_command_bindings(command_id,resource_id,generation) VALUES(?,?,?)`, []any{c.ID, c.ResourceID, c.Generation}},
		{`INSERT INTO counter_command_bindings(command_id,lifetime) SELECT ?,lifetime FROM counter_command_bindings WHERE command_id=?`, []any{c.ID, old.ID}},
	} {
		if _, e = tx.Exec(q.sql, q.args...); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	return c
}

func TestWGPolicyJournalRevisionFencingAndReadOnlyReplay(t *testing.T) {
	for _, mode := range []string{"newpolicy", "samepolicy", "samedifferent", "stale", "epochrebind"} {
		t.Run(mode, func(t *testing.T) {
			s, c, b, p := policyFixture(t)
			ctx := context.Background()
			if _, e := s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
				t.Fatal(e)
			}
			if e := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 20}}, 1000); e != nil {
				t.Fatal(e)
			}
			spec := p.Spec()
			switch mode {
			case "newpolicy":
				spec.Revision = 2
				spec.SpeedKbps = new(int64)
				*spec.SpeedKbps = 100
				spec.KnownSpentUpload = 20
			case "samedifferent":
				spec.SpeedKbps = new(int64)
				*spec.SpeedKbps = 100
			case "stale":
				spec.Revision = 2
			case "epochrebind":
				spec.Revision = 2
				spec.MeterEpoch = c.ID
			}
			p2, e := wgpolicy.New(spec)
			if e != nil {
				t.Fatal(e)
			}
			next := policyNextFixture(t, s, c, p2)
			st, e := s.RegisterPolicy(ctx, next, peerIdentity, b, p2)
			if mode == "samedifferent" || mode == "epochrebind" {
				if !errors.Is(e, ErrConflict) {
					t.Fatal("policy conflict accepted", e)
				}
				return
			}
			if e != nil || st.FirstObservedUnix != 1000 {
				t.Fatal("policy update reset meter/start", e)
			}
			if mode == "stale" {
				spec.Revision = 1
				p3, _ := wgpolicy.New(spec)
				next = policyNextFixture(t, s, next, p3)
				if _, e = s.RegisterPolicy(ctx, next, peerIdentity, b, p3); !errors.Is(e, ErrStale) {
					t.Fatal("stale policy accepted", e)
				}
				return
			}
			if _, e = s.db.Exec(`CREATE TRIGGER forbid_policy_insert BEFORE INSERT ON wireguard_policy_commands BEGIN SELECT RAISE(ABORT,'synthetic forbidden replay write');END;CREATE TRIGGER forbid_meter_update BEFORE UPDATE ON policy_user_meters BEGIN SELECT RAISE(ABORT,'synthetic forbidden replay write');END`); e != nil {
				t.Fatal(e)
			}
			if _, e = s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
				t.Fatal("historical policy replay wrote/failed", e)
			}
		})
	}
}
func TestWGPolicyJournalRegistrationAndFirstObservation(t *testing.T) {
	ctx := context.Background()
	s, c, b, p := policyFixture(t)
	st, e := s.RegisterPolicy(ctx, c, peerIdentity, b, p)
	if e != nil || st.FirstObservedUnix != 0 || st.EffectiveDeadlineUnix != 0 {
		t.Fatal("unused policy not waiting", e)
	}
	if _, e = s.ObservePolicyFirstUse(ctx, b.ResourceID, 1, 1, 1000); !errors.Is(e, ErrConflict) {
		t.Fatal("absence inferred as first use", e)
	}
	if e = s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 10, DownloadBytes: 20}}, 1000); e != nil {
		t.Fatal(e)
	}
	st, e = s.ReadPolicy(ctx, b.ResourceID, 1)
	if e != nil || st.FirstObservedUnix != 1000 || st.EffectiveDeadlineUnix != 87400 {
		t.Fatal("first observation not atomic", e)
	}
	if e = s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 30, DownloadBytes: 50}}, 2000); e != nil {
		t.Fatal(e)
	}
	again, e := s.ObservePolicyFirstUse(ctx, b.ResourceID, 1, 1, 3000)
	if e != nil || again.FirstObservedUnix != 1000 {
		t.Fatal("first observation extended", e)
	}
	total, e := s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
	if e != nil || total.UploadBytes != 30 || total.DownloadBytes != 50 {
		t.Fatal("wrong exact total", e)
	}
	if _, e = s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
		t.Fatal("registration replay", e)
	}
	var path string
	_ = s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s = openTest(t, filepath.Dir(path))
	st, e = s.ReadPolicy(ctx, b.ResourceID, 1)
	if e != nil || st.FirstObservedUnix != 1000 {
		t.Fatal("restart lost first use", e)
	}
}
func TestWGPolicyJournalRejectsUnprovedRegistration(t *testing.T) {
	for _, mode := range []string{"wrongidentity", "wronguser", "wronglifetime", "wrongpayload", "completedbackfill", "floor", "epochrebind"} {
		t.Run(mode, func(t *testing.T) {
			s, c, b, p := policyFixture(t)
			ctx := context.Background()
			stamp := peerIdentity
			switch mode {
			case "wrongidentity":
				stamp[0] ^= 1
			case "wronguser":
				b.UserID = c.ID
			case "wronglifetime":
				b.Lifetime = c.ID
			case "wrongpayload":
				spec := p.Spec()
				spec.SpeedKbps = new(int64)
				*spec.SpeedKbps = 10
				p, _ = wgpolicy.New(spec)
			case "completedbackfill":
				_, _ = s.db.Exec(`UPDATE inbox SET state='completed',completed_at=1 WHERE command_id=?`, c.ID)
			case "floor":
				spec := p.Spec()
				spec.KnownSpentUpload = 1
				p, _ = wgpolicy.New(spec)
				c = policyCommandFixture(t, s, c, p)
			case "epochrebind":
				if _, e := s.RegisterPolicy(ctx, c, stamp, b, p); e != nil {
					t.Fatal(e)
				}
				spec := p.Spec()
				spec.MeterEpoch = c.ID
				p, _ = wgpolicy.New(spec)
				c = policyCommandFixture(t, s, c, p)
			}
			if _, e := s.RegisterPolicy(ctx, c, stamp, b, p); e == nil {
				t.Fatal("unproved registration accepted")
			}
		})
	}
}
func TestWGPolicyJournalBatchRollbackAndFrozenFlightTotals(t *testing.T) {
	s, c, b, p := policyFixture(t)
	ctx := context.Background()
	if _, e := s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec(`CREATE TRIGGER reject_first BEFORE UPDATE OF first_observed ON policy_user_meters BEGIN SELECT RAISE(ABORT,'synthetic first observation failure');END`); e != nil {
		t.Fatal(e)
	}
	if e := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 10, DownloadBytes: 20}}, 1000); e == nil {
		t.Fatal("fault not surfaced")
	}
	total, e := s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
	if e != nil || total.UploadBytes != 0 || total.DownloadBytes != 0 {
		t.Fatal("partial total", e)
	}
	points, e := s.PendingCounterBatch(ctx, 1)
	if e != nil || len(points) != 0 {
		t.Fatal("partial sample", e)
	}
	_, _ = s.db.Exec(`DROP TRIGGER reject_first`)
	if e = s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 10, DownloadBytes: 20}}); e != nil {
		t.Fatal(e)
	}
	frozen, e := s.PendingCounterBatch(ctx, 1)
	if e != nil || len(frozen) != 1 {
		t.Fatal("flight")
	}
	if e = s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 30, DownloadBytes: 60, Terminal: true}}); e != nil {
		t.Fatal(e)
	}
	if e = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{frozen[0].Sample}); e != nil {
		t.Fatal(e)
	}
	if e = s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 30, DownloadBytes: 60, Terminal: true}}); e != nil {
		t.Fatal(e)
	}
	total, e = s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
	if e != nil || total.UploadBytes != 30 || total.DownloadBytes != 60 {
		t.Fatal("ACK/terminal double credit", e)
	}
	second := b
	second.Lifetime = "71717171-7171-4171-8171-717171717171"
	second.Generation = 2
	if e = s.RegisterCounter(ctx, second, accounting.Sample{Lifetime: second.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}); e != nil {
		t.Fatal(e)
	}
	if e = s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: second.Lifetime, UploadBytes: 105, DownloadBytes: 207}}); e != nil {
		t.Fatal(e)
	}
	total, e = s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
	if e != nil || total.UploadBytes != 35 || total.DownloadBytes != 67 {
		t.Fatal("retired/rekey baseline counted", e)
	}
	if _, e = s.ReadObservedTotal(ctx, b.UserID, c.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("meter rebound", e)
	}
}
func TestWGPolicyJournalTotalOverflowRollsBack(t *testing.T) {
	s, c, b, p := policyFixture(t)
	ctx := context.Background()
	if _, e := s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec(`UPDATE observed_user_totals SET upload_bytes=? WHERE user_id=?`, int64(math.MaxInt64), b.UserID); e != nil {
		t.Fatal(e)
	}
	if e := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 1}}); !errors.Is(e, ErrCounterOverflow) {
		t.Fatal("overflow accepted", e)
	}
	var latest int64
	_ = s.db.QueryRow(`SELECT latest_up FROM counter_spool WHERE lifetime=?`, b.Lifetime).Scan(&latest)
	if latest != 0 {
		t.Fatal("partial sample on overflow")
	}
}

func TestWGPolicyJournalConcurrentPositiveReconcileDoesNotRecredit(t *testing.T) {
	s, c, b, p := policyFixture(t)
	ctx := context.Background()
	if _, e := s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
		t.Fatal(e)
	}
	point := CounterPoint{Lifetime: b.Lifetime, UploadBytes: 10, DownloadBytes: 20}
	if e := s.RecordCounterBatch(ctx, []CounterPoint{point}); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- s.RecordCounterBatchObserved(ctx, []CounterPoint{point}, 1000) }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("reconciliation failed", e)
		}
	}
	st, e := s.ReadPolicy(ctx, b.ResourceID, 1)
	if e != nil || st.FirstObservedUnix != 1000 {
		t.Fatal("unchanged positive sample never started first use", e)
	}
	total, e := s.ReadObservedTotal(ctx, b.UserID, policyEpoch)
	if e != nil || total.UploadBytes != 10 || total.DownloadBytes != 20 {
		t.Fatal("reconcile recredited", e)
	}
}

func TestWGPolicyJournalInputContextAndSanitizedStorage(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		var s *Store
		if v, e := s.ReadPolicy(context.Background(), sampleCommand().ResourceID, 1); !errors.Is(e, accounting.ErrInvalid) || v.Snapshot.Valid() {
			t.Fatal("nil accepted")
		}
	})
	t.Run("closed", func(t *testing.T) {
		s, _, b, _ := policyFixture(t)
		_ = s.Close()
		if v, e := s.ReadObservedTotal(context.Background(), b.UserID, policyEpoch); !errors.Is(e, ErrClosed) || v.UserID != "" {
			t.Fatal("closed accepted")
		}
	})
	t.Run("cancel", func(t *testing.T) {
		s, _, b, _ := policyFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if e := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 1}}, 1000); !errors.Is(e, context.Canceled) {
			t.Fatal("cancellation hidden", e)
		}
	})
	t.Run("storage", func(t *testing.T) {
		s, _, b, _ := policyFixture(t)
		if _, e := s.db.Exec(`ALTER TABLE wireguard_policy_commands RENAME TO synthetic_unavailable`); e != nil {
			t.Fatal(e)
		}
		if v, e := s.ReadPolicy(context.Background(), b.ResourceID, 1); e != ErrPolicyStorage || v.Snapshot.Valid() {
			t.Fatal("SQL detail or partial state escaped")
		}
	})
}
