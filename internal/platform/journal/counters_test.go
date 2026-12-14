package journal

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
)

const testLifetime = "99999999-9999-4999-8999-999999999999"

func counterFixture(t *testing.T) (*Store, CounterBinding, accounting.Sample) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	b := CounterBinding{Lifetime: testLifetime, NodeID: testNode, UserID: otherNode, ResourceID: sampleCommand().ResourceID, Generation: 1, Protocol: "wireguard"}
	base := accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}
	if err := s.RegisterCounter(context.Background(), b, base); err != nil {
		t.Fatal(err)
	}
	return s, b, base
}

func TestCounterSpoolCoalescesBehindFrozenFlight(t *testing.T) {
	ctx := context.Background()
	s, b, base := counterFixture(t)
	if frames, err := s.PendingCounterBatch(ctx, 256); err != nil || len(frames) != 0 {
		t.Fatal("baseline incorrectly queued", err)
	}
	for _, v := range []int64{120, 140, 160} {
		if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: v, DownloadBytes: 2 * v}}); err != nil {
			t.Fatal(err)
		}
	}
	a, err := s.PendingCounterBatch(ctx, 256)
	if err != nil || len(a) != 1 || a[0].Sample.Sequence != 4 || a[0].Sample.UploadBytes != 160 || a[0].Baseline != base || a[0].Binding != b {
		t.Fatal("wrong cumulative frame", err)
	}
	if err = s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 180, DownloadBytes: 360}}); err != nil {
		t.Fatal(err)
	}
	again, err := s.PendingCounterBatch(ctx, 256)
	if err != nil || len(again) != 1 || again[0] != a[0] {
		t.Fatal("flight changed", err)
	}
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{a[0].Sample}); err != nil {
		t.Fatal(err)
	}
	next, err := s.PendingCounterBatch(ctx, 256)
	if err != nil || len(next) != 1 || next[0].Sample.Sequence != 5 || next[0].Sample.UploadBytes != 180 {
		t.Fatal("sample during flight lost", err)
	}
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{a[0].Sample}); err != nil {
		t.Fatal("old ACK", err)
	}
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{next[0].Sample}); err != nil {
		t.Fatal(err)
	}
	done, err := s.PendingCounterBatch(ctx, 256)
	if err != nil || len(done) != 0 {
		t.Fatal("queue not drained", err)
	}
	if err = s.RegisterCounter(ctx, b, base); err != nil {
		t.Fatal("original registration replay", err)
	}
	b.UserID = sampleCommand().ID
	if err = s.RegisterCounter(ctx, b, base); !errors.Is(err, ErrConflict) {
		t.Fatal("binding changed", err)
	}
}

func TestCounterSpoolRestartAndAcknowledgementConflict(t *testing.T) {
	ctx := context.Background()
	s, b, _ := counterFixture(t)
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 1000, DownloadBytes: 900}}); err != nil {
		t.Fatal(err)
	}
	frames, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 {
		t.Fatal(err)
	}
	var dbpath string
	if err = s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dbpath); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, filepath.Dir(dbpath))
	replay, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(replay) != 1 || replay[0] != frames[0] {
		t.Fatal("reopen lost frame", err)
	}
	bad := frames[0].Sample
	bad.DownloadBytes++
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{bad}); !errors.Is(err, ErrConflict) {
		t.Fatal("bad ACK accepted", err)
	}
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{frames[0].Sample}); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{bad}); !errors.Is(err, ErrConflict) {
		t.Fatal("same-sequence altered ACK", err)
	}
}

func TestCounterSpoolAtomicRegressionTerminalAndNoWrite(t *testing.T) {
	ctx := context.Background()
	s, b, _ := counterFixture(t)
	point := CounterPoint{Lifetime: b.Lifetime, UploadBytes: 150, DownloadBytes: 300}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{point, {Lifetime: "88888888-8888-4888-8888-888888888888", UploadBytes: 1}}); !errors.Is(err, ErrCounterMissing) {
		t.Fatal(err)
	}
	frames, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 0 {
		t.Fatal("partial batch committed", err)
	}
	if err = s.RecordCounterBatch(ctx, []CounterPoint{point}); err != nil {
		t.Fatal(err)
	}
	var before, after int64
	s.db.QueryRow(`SELECT total_changes()`).Scan(&before)
	if err = s.RecordCounterBatch(ctx, []CounterPoint{point}); err != nil {
		t.Fatal(err)
	}
	s.db.QueryRow(`SELECT total_changes()`).Scan(&after)
	if before != after {
		t.Fatal("unchanged counters wrote WAL")
	}
	point.UploadBytes = 149
	if err = s.RecordCounterBatch(ctx, []CounterPoint{point}); !errors.Is(err, accounting.ErrRegression) {
		t.Fatal(err)
	}
	point.UploadBytes = 150
	point.Terminal = true
	if err = s.RecordCounterBatch(ctx, []CounterPoint{point}); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordCounterBatch(ctx, []CounterPoint{point}); err != nil {
		t.Fatal("terminal exact retry", err)
	}
	point.UploadBytes++
	if err = s.RecordCounterBatch(ctx, []CounterPoint{point}); !errors.Is(err, accounting.ErrClosed) {
		t.Fatal(err)
	}
}

func TestCounterSpoolValidationAndOverflow(t *testing.T) {
	ctx := context.Background()
	s, b, base := counterFixture(t)
	for name, change := range map[string]func(*CounterBinding, *accounting.Sample){
		"wrong-node": func(b *CounterBinding, _ *accounting.Sample) { b.NodeID = otherNode },
		"nonuuid":    func(b *CounterBinding, _ *accounting.Sample) { b.UserID = "bad" },
		"protocol":   func(b *CounterBinding, _ *accounting.Sample) { b.Protocol = "openvpn" },
		"generation": func(b *CounterBinding, _ *accounting.Sample) { b.Generation = 0 },
		"sequence":   func(_ *CounterBinding, s *accounting.Sample) { s.Sequence = 2 },
		"terminal":   func(_ *CounterBinding, s *accounting.Sample) { s.Terminal = true },
		"negative":   func(_ *CounterBinding, s *accounting.Sample) { s.UploadBytes = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad, baseline := b, base
			change(&bad, &baseline)
			if err := s.RegisterCounter(ctx, bad, baseline); err == nil {
				t.Fatal("invalid registration accepted")
			}
		})
	}
	for _, limit := range []int{0, -1, 257} {
		if _, err := s.PendingCounterBatch(ctx, limit); err == nil {
			t.Fatal("bad limit")
		}
	}
	if err := s.RecordCounterBatch(ctx, nil); err == nil {
		t.Fatal("empty batch")
	}
	if err := s.AcknowledgeCounterBatch(ctx, nil); err == nil {
		t.Fatal("empty ACK")
	}
	if _, err := s.db.Exec(`UPDATE counter_spool SET latest_sequence=?,ready_order=1 WHERE lifetime=?`, int64(math.MaxInt64), b.Lifetime); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 101, DownloadBytes: 201}}); !errors.Is(err, ErrCounterOverflow) {
		t.Fatal("overflow", err)
	}
}

func TestCounterSpoolConcurrentIdempotentSamples(t *testing.T) {
	ctx := context.Background()
	s, b, _ := counterFixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 500, DownloadBytes: 700}}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	frames, err := s.PendingCounterBatch(ctx, 256)
	if err != nil || len(frames) != 1 || frames[0].Sample.Sequence != 2 {
		t.Fatal("duplicate concurrent sample", err)
	}
}

func TestCounterSpoolAckBatchRollbackAndFairness(t *testing.T) {
	ctx := context.Background()
	s, b, base := counterFixture(t)
	other := b
	other.Lifetime = "77777777-7777-4777-8777-777777777777"
	other.ResourceID = otherNode
	base.Lifetime = other.Lifetime
	if err := s.RegisterCounter(ctx, other, base); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 110, DownloadBytes: 220}, {Lifetime: other.Lifetime, UploadBytes: 130, DownloadBytes: 260}}); err != nil {
		t.Fatal(err)
	}
	frames, err := s.PendingCounterBatch(ctx, 2)
	if err != nil || len(frames) != 2 || frames[0].Binding != b {
		t.Fatal("ready order", err)
	}
	bad := frames[1].Sample
	bad.UploadBytes++
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{frames[0].Sample, bad}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	replay, err := s.PendingCounterBatch(ctx, 2)
	if err != nil || len(replay) != 2 || replay[0] != frames[0] {
		t.Fatal("partial ACK batch committed", err)
	}
	if err = s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 140, DownloadBytes: 280}}); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeCounterBatch(ctx, []accounting.Sample{frames[0].Sample}); err != nil {
		t.Fatal(err)
	}
	next, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(next) != 1 || next[0].Binding != other {
		t.Fatal("new hot sample starved other lifetime", err)
	}
}

func TestCounterSpoolCorruptSameSequenceAndCancellation(t *testing.T) {
	ctx := context.Background()
	s, b, _ := counterFixture(t)
	if _, err := s.db.Exec(`UPDATE counter_spool SET latest_up=101 WHERE lifetime=?`, b.Lifetime); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 102, DownloadBytes: 202}}); !errors.Is(err, ErrConflict) {
		t.Fatal("corrupt same sequence accepted", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.PendingCounterBatch(cancelled, 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := s.PendingCounterBatch(nil, 1); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PendingCounterBatch(ctx, 1); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	var absent *Store
	if err := absent.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime}}); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal(err)
	}
}
