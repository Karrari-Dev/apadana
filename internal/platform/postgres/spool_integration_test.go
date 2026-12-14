package postgres

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/agent/telemetry"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/journal"
)

const spoolLifetime = "99999999-9999-4999-8999-999999999999"
const spoolResource = "88888888-8888-4888-8888-888888888888"

func spoolFixture(t *testing.T, ctx context.Context) (*journal.Store, journal.CounterBinding, accounting.Sample) {
	t.Helper()
	s, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), testNode)
	if err != nil {
		t.Fatal("open isolated synthetic journal")
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error("close isolated journal")
		}
	})
	b := journal.CounterBinding{Lifetime: spoolLifetime, NodeID: testNode, UserID: accountingUser, ResourceID: spoolResource, Generation: 1, Protocol: "wireguard"}
	base := accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}
	if err := s.RegisterCounter(ctx, b, base); err != nil {
		t.Fatal("register local synthetic baseline")
	}
	return s, b, base
}

func registerSpoolCentral(t *testing.T, ctx context.Context, s *AccountingStore, b journal.CounterBinding, base accounting.Sample, node string) {
	t.Helper()
	created, err := s.RegisterLifetimeBatch(ctx, []CounterRegistration{{Binding: CounterBinding{Lifetime: b.Lifetime, NodeID: node, UserID: b.UserID, Protocol: b.Protocol}, Baseline: base}})
	if err != nil || len(created) != 1 || !created[0] {
		t.Fatal("trusted central baseline registration")
	}
}

type spoolPGSink struct {
	store          *AccountingStore
	seen           [][]accounting.Sample
	loseResultOnce bool
	afterCommit    func(context.Context) error
}

func (s *spoolPGSink) Deliver(ctx context.Context, node string, samples []accounting.Sample) ([]telemetry.DeliveryReceipt, error) {
	s.seen = append(s.seen, append([]accounting.Sample(nil), samples...))
	receipts, err := s.store.IngestBatch(ctx, node, samples)
	if err != nil {
		return nil, err
	}
	if s.afterCommit != nil {
		f := s.afterCommit
		s.afterCommit = nil
		if err := f(ctx); err != nil {
			return nil, err
		}
	}
	if s.loseResultOnce {
		s.loseResultOnce = false
		return nil, errors.New("synthetic lost committed response")
	}
	out := make([]telemetry.DeliveryReceipt, len(receipts))
	for i, r := range receipts {
		out[i] = telemetry.DeliveryReceipt{Sample: r.Sample}
	}
	return out, nil
}

type spoolAckFault struct {
	store               *journal.Store
	failOnce            bool
	commitBeforeFailure bool
}

func (s *spoolAckFault) PendingCounterBatch(ctx context.Context, limit int) ([]journal.CounterFrame, error) {
	return s.store.PendingCounterBatch(ctx, limit)
}
func (s *spoolAckFault) AcknowledgeCounterBatch(ctx context.Context, samples []accounting.Sample) error {
	if s.failOnce {
		s.failOnce = false
		if s.commitBeforeFailure {
			if err := s.store.AcknowledgeCounterBatch(ctx, samples); err != nil {
				return err
			}
		}
		return errors.New("synthetic lost local ACK")
	}
	return s.store.AcknowledgeCounterBatch(ctx, samples)
}

func requireSpoolTotals(t *testing.T, poolStore *AccountingStore, ctx context.Context, up, down int64) {
	t.Helper()
	var got accounting.Credit
	if err := poolStore.pool.QueryRow(ctx, `SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1`, accountingUser).Scan(&got.UploadBytes, &got.DownloadBytes); err != nil || got != (accounting.Credit{UploadBytes: up, DownloadBytes: down}) {
		t.Fatal("wrong committed cumulative user credit")
	}
	if err := poolStore.pool.QueryRow(ctx, `SELECT upload_bytes,download_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`, accountingUser).Scan(&got.UploadBytes, &got.DownloadBytes); err != nil || got != (accounting.Credit{UploadBytes: up, DownloadBytes: down}) {
		t.Fatal("wrong committed cumulative protocol credit")
	}
}

func requireSpoolPending(t *testing.T, ctx context.Context, s *journal.Store, want int) []journal.CounterFrame {
	t.Helper()
	frames, err := s.PendingCounterBatch(ctx, 256)
	if err != nil || len(frames) != want {
		t.Fatal("wrong durable pending frame count")
	}
	return frames
}

func TestCounterSpoolPostgresDeliveryConservesCreditsAndTerminal(t *testing.T) {
	pool, ctx := database(t)
	central := NewAccountingStore(pool)
	local, b, base := spoolFixture(t, ctx)
	registerSpoolCentral(t, ctx, central, b, base, testNode)
	requireSpoolTotals(t, central, ctx, 0, 0)
	source := &spoolAckFault{store: local, failOnce: true}
	sink := &spoolPGSink{store: central}
	pump, err := telemetry.New(testNode, source, sink, 256)
	if err != nil {
		t.Fatal("construct isolated pump")
	}
	if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 280}}); err != nil {
		t.Fatal("record first sample")
	}
	first := requireSpoolPending(t, ctx, local, 1)[0].Sample
	if n, err := pump.Flush(ctx); n != 0 || !errors.Is(err, telemetry.ErrAcknowledgement) {
		t.Fatal("local ACK fault not surfaced")
	}
	requireSpoolTotals(t, central, ctx, 50, 80)
	if replay := requireSpoolPending(t, ctx, local, 1)[0].Sample; replay != first {
		t.Fatal("local failure replaced frozen sample")
	}
	if n, err := pump.Flush(ctx); n != 1 || err != nil {
		t.Fatal("committed sample replay failed")
	}
	requireSpoolTotals(t, central, ctx, 50, 80)
	if len(sink.seen) != 2 || sink.seen[0][0] != sink.seen[1][0] {
		t.Fatal("retry did not send identical committed sample")
	}
	requireSpoolPending(t, ctx, local, 0)
	if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 180, DownloadBytes: 330}}); err != nil {
		t.Fatal("record second sample")
	}
	sink.afterCommit = func(ctx context.Context) error {
		return local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 200, DownloadBytes: 360}})
	}
	if n, err := pump.Flush(ctx); n != 1 || err != nil {
		t.Fatal("deliver while latest advances")
	}
	requireSpoolTotals(t, central, ctx, 80, 130)
	latest := requireSpoolPending(t, ctx, local, 1)[0].Sample
	if latest.Sequence != 4 || latest.UploadBytes != 200 || latest.DownloadBytes != 360 {
		t.Fatal("latest during flight lost")
	}
	if n, err := pump.Flush(ctx); n != 1 || err != nil {
		t.Fatal("deliver newer cumulative remainder")
	}
	requireSpoolTotals(t, central, ctx, 100, 160)
	if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 200, DownloadBytes: 360, Terminal: true}}); err != nil {
		t.Fatal("record terminal")
	}
	if n, err := pump.Flush(ctx); n != 1 || err != nil {
		t.Fatal("deliver terminal")
	}
	requireSpoolTotals(t, central, ctx, 100, 160)
	if checkpoint := accountingCheckpoint(t, pool, ctx, b.Lifetime); !checkpoint.Terminal || checkpoint.Sequence != 5 {
		t.Fatal("central terminal missing")
	}
	requireSpoolPending(t, ctx, local, 0)
	if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 201, DownloadBytes: 360, Terminal: true}}); !errors.Is(err, accounting.ErrClosed) {
		t.Fatal("terminal reopened")
	}
	if n, err := pump.Flush(ctx); n != 0 || err != nil {
		t.Fatal("drained flush not empty")
	}
}

func TestCounterSpoolPostgresUncertainCommitRecovery(t *testing.T) {
	for _, stage := range []string{"central_response_lost", "local_ack_before_commit", "local_ack_after_commit"} {
		t.Run(stage, func(t *testing.T) {
			pool, ctx := database(t)
			central := NewAccountingStore(pool)
			local, b, base := spoolFixture(t, ctx)
			registerSpoolCentral(t, ctx, central, b, base, testNode)
			source := &spoolAckFault{store: local}
			sink := &spoolPGSink{store: central}
			wantErr := telemetry.ErrAcknowledgement
			switch stage {
			case "central_response_lost":
				sink.loseResultOnce = true
				wantErr = telemetry.ErrDelivery
			case "local_ack_before_commit":
				source.failOnce = true
			case "local_ack_after_commit":
				source.failOnce = true
				source.commitBeforeFailure = true
			}
			pump, err := telemetry.New(testNode, source, sink, 256)
			if err != nil {
				t.Fatal("construct")
			}
			if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 280}}); err != nil {
				t.Fatal("record")
			}
			if n, err := pump.Flush(ctx); n != 0 || !errors.Is(err, wantErr) {
				t.Fatal("uncertainty not retained")
			}
			requireSpoolTotals(t, central, ctx, 50, 80)
			wantCount := 1
			if stage == "local_ack_after_commit" {
				wantCount = 0
			}
			if n, err := pump.Flush(ctx); n != wantCount || err != nil {
				t.Fatal("uncertain retry failed")
			}
			requireSpoolTotals(t, central, ctx, 50, 80)
			requireSpoolPending(t, ctx, local, 0)
			if stage != "local_ack_after_commit" && (len(sink.seen) != 2 || sink.seen[0][0] != sink.seen[1][0]) {
				t.Fatal("uncertain retry sample changed")
			}
		})
	}
}

func TestCounterSpoolPostgresOwnershipAndRegistrationFailClosed(t *testing.T) {
	for _, mode := range []string{"unregistered", "wrong_node"} {
		t.Run(mode, func(t *testing.T) {
			pool, ctx := database(t)
			central := NewAccountingStore(pool)
			local, b, base := spoolFixture(t, ctx)
			if mode == "wrong_node" {
				registerSpoolCentral(t, ctx, central, b, base, otherNode)
			}
			if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 280}}); err != nil {
				t.Fatal("record")
			}
			sink := &spoolPGSink{store: central}
			pump, err := telemetry.New(testNode, local, sink, 256)
			if err != nil {
				t.Fatal("construct")
			}
			before := requireSpoolPending(t, ctx, local, 1)[0]
			if mode == "unregistered" {
				if n, err := pump.Flush(ctx); n != 1 || err != nil {
					t.Fatal("an erased lifetime sample was not acknowledged as stale", n, err)
				}
				requireSpoolPending(t, ctx, local, 0)
				var credited int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM accounting_user_totals`).Scan(&credited); err != nil || credited != 0 {
					t.Fatal("an erased lifetime sample was credited", credited, err)
				}
			} else {
				if n, err := pump.Flush(ctx); n != 0 || !errors.Is(err, telemetry.ErrDelivery) {
					t.Fatal("unowned telemetry accepted")
				}
				if after := requireSpoolPending(t, ctx, local, 1)[0]; after != before {
					t.Fatal("failed delivery cleared/rebound local sample")
				}
			}
			var registrations int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM accounting_lifetimes`).Scan(&registrations); err != nil {
				t.Fatal("count trusted registrations")
			}
			if mode == "unregistered" && registrations != 0 {
				t.Fatal("telemetry created registration authority")
			}
			if mode == "wrong_node" {
				requireSpoolTotals(t, central, ctx, 0, 0)
			}
		})
	}
}

func TestCounterSpoolPostgresAcknowledgesSentSampleNotHighWater(t *testing.T) {
	pool, ctx := database(t)
	central := NewAccountingStore(pool)
	local, b, base := spoolFixture(t, ctx)
	registerSpoolCentral(t, ctx, central, b, base, testNode)
	if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 280}}); err != nil {
		t.Fatal("record first")
	}
	old := requireSpoolPending(t, ctx, local, 1)[0].Sample
	if err := local.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 200, DownloadBytes: 360}}); err != nil {
		t.Fatal("record latest")
	}
	latest := accounting.Sample{Lifetime: b.Lifetime, Sequence: 3, UploadBytes: 200, DownloadBytes: 360}
	if _, err := central.IngestBatch(ctx, testNode, []accounting.Sample{latest}); err != nil {
		t.Fatal("commit later cumulative sample")
	}
	pump, err := telemetry.New(testNode, local, &spoolPGSink{store: central}, 256)
	if err != nil {
		t.Fatal("construct")
	}
	if n, err := pump.Flush(ctx); n != 1 || err != nil {
		t.Fatal("stale sent sample receipt confused with checkpoint")
	}
	frame := requireSpoolPending(t, ctx, local, 1)[0]
	if frame.Sample == old || frame.Sample != latest {
		t.Fatal("old ACK consumed newer pending sample")
	}
	if n, err := pump.Flush(ctx); n != 1 || err != nil {
		t.Fatal("latest duplicate delivery")
	}
	requireSpoolTotals(t, central, ctx, 100, 160)
	requireSpoolPending(t, ctx, local, 0)
}
