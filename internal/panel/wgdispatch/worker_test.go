package wgdispatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5/pgxpool"
)

const workerTestNode = "11111111-1111-4111-8111-111111111111"

func deniedWorkerConfig() WorkerConfig {
	return WorkerConfig{
		Pool: &pgxpool.Pool{}, Queue: postgres.NewQueue(nil),
		WireGuard: &postgres.WireGuardStore{}, Box: &secretbox.Box{},
		Client: &wgipc.Client{},
		NodeID: workerTestNode, Concurrency: 4,
	}
}

func TestRemoveRetryUsesPlainApply(t *testing.T) {
	d := func(op string, generation, revision int64, recovery bool) postgres.Delivery {
		return postgres.Delivery{Command: postgres.Command{Operation: op, Generation: generation, Revision: revision}, RecoveryProofRequired: recovery}
	}
	if recoveryApply(d("remove", 1, 1, true)) || !recoveryApply(d("ensure", 1, 1, true)) || recoveryApply(d("ensure", 1, 1, false)) || recoveryApply(d("remove", 1, 1, false)) {
		t.Fatal("a retried removal must use the plain apply path")
	}
	if recoveryApply(d("ensure", 2, 1, true)) || recoveryApply(d("ensure", 1, 2, true)) {
		t.Fatal("a revived later generation or revision must use the plain apply path")
	}
}

func TestRetriedEnsureLeavesTheBatch(t *testing.T) {
	d := postgres.Delivery{Command: postgres.Command{Operation: "ensure", Generation: 2, Revision: 1}, Attempts: 1}
	if !batchable(d) {
		t.Fatal("a first ensure must be batched")
	}
	d.Attempts = 2
	if batchable(d) {
		t.Fatal("a retried ensure stayed in the batch path that cannot replace a leftover peer")
	}
	d.Attempts, d.RecoveryProofRequired = 1, true
	if batchable(d) {
		t.Fatal("a revived ensure stayed in the batch path")
	}
}

func TestWorkerInvalidConfiguration(t *testing.T) {
	cases := []struct {
		name string
		edit func(*WorkerConfig)
	}{
		{"pool", func(c *WorkerConfig) { c.Pool = nil }},
		{"queue", func(c *WorkerConfig) { c.Queue = nil }},
		{"wireguard", func(c *WorkerConfig) { c.WireGuard = nil }},
		{"box", func(c *WorkerConfig) { c.Box = nil }},
		{"client", func(c *WorkerConfig) { c.Client = nil }},
		{"empty_node", func(c *WorkerConfig) { c.NodeID = "" }},
		{"zero_node", func(c *WorkerConfig) { c.NodeID = "00000000-0000-0000-0000-000000000000" }},
		{"uppercase_node", func(c *WorkerConfig) { c.NodeID = "aaaaaaaa-AAAA-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"zero_concurrency", func(c *WorkerConfig) { c.Concurrency = 0 }},
		{"negative_concurrency", func(c *WorkerConfig) { c.Concurrency = -1 }},
		{"excess_concurrency", func(c *WorkerConfig) { c.Concurrency = 17 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := deniedWorkerConfig()
			tc.edit(&cfg)
			w, err := NewWorker(cfg)
			if w != nil || err != ErrInvalid {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}

func TestWorkerAdmissionRejectsBeforeAnyClaim(t *testing.T) {
	for _, concurrency := range []int{1, 16} {
		t.Run(fmt.Sprintf("concurrency_%d", concurrency), func(t *testing.T) {
			cfg := deniedWorkerConfig()
			cfg.Concurrency = concurrency
			w, err := NewWorker(cfg)
			if err != nil {
				t.Fatal("valid shape rejected")
			}
			for range 2 {
				result, err := w.RunBatch(context.Background())
				if result != (BatchResult{}) || !errors.Is(err, ErrDenied) {
					t.Fatal("unauthenticated or stale client reached the queue")
				}
			}
		})
	}
}

func TestWorkerInvalidAndCanceledContexts(t *testing.T) {
	var absent *Worker
	w, err := NewWorker(deniedWorkerConfig())
	if err != nil {
		t.Fatal("configuration failed")
	}
	for _, candidate := range []*Worker{absent, {}, w} {
		result, err := candidate.RunBatch(nil)
		if result != (BatchResult{}) || err != ErrInvalid {
			t.Fatal("nil context/worker accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := w.RunBatch(ctx)
	if result != (BatchResult{}) || err != context.Canceled {
		t.Fatal("cancellation did not precede admission")
	}
}

func TestWorkerCopiesShareBusyAdmission(t *testing.T) {
	w, err := NewWorker(deniedWorkerConfig())
	if err != nil {
		t.Fatal("configuration failed")
	}
	copy := *w
	if !w.state.busy.CompareAndSwap(false, true) {
		t.Fatal("initially busy")
	}
	result, err := copy.RunBatch(context.Background())
	if result != (BatchResult{}) || err != ErrBusy {
		t.Fatal("copy admitted overlapping batch")
	}
	w.state.busy.Store(false)
	result, err = copy.RunBatch(context.Background())
	if result != (BatchResult{}) || err != ErrDenied {
		t.Fatal("busy state failed to release")
	}
}

func TestWorkerRedactionAndCountOnlyResult(t *testing.T) {
	cfg := deniedWorkerConfig()
	w, err := NewWorker(cfg)
	if err != nil {
		t.Fatal("configuration failed")
	}
	for _, value := range []any{cfg, *w} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(verb, value) != "wgdispatch[redacted]" {
				t.Fatal("worker configuration escaped redaction")
			}
		}
		raw, err := json.Marshal(value)
		if err != nil || string(raw) != `"[redacted]"` {
			t.Fatal("JSON escaped redaction")
		}
	}
	raw, err := json.Marshal(BatchResult{Claimed: 4, Completed: 1, Deferred: 1, Dead: 1, Inconclusive: 1})
	if err != nil || string(raw) != `{"Claimed":4,"Completed":1,"Deferred":1,"Dead":1,"Inconclusive":1}` {
		t.Fatal("batch DTO is not the fixed count-only shape")
	}
}

func TestWorkerFailTransitionCounts(t *testing.T) {

	for _, tc := range []struct {
		name     string
		attempts int
		failErr  error
		want     deliveryKind
		wantErr  error
	}{
		{"queued_after_confirmed_fail", 9, nil, deliveryDeferred, ErrTransport},
		{"dead_after_confirmed_last_fail", 10, nil, deliveryDead, ErrTransport},
		{"lease_lost_is_not_confirmed_dead", 10, postgres.ErrLeaseLost, deliveryDeferred, nil},
		{"ambiguous_fail_is_not_confirmed_dead", 10, errors.New("private SQL/transport detail"), deliveryInconclusive, ErrStorage},
		{"ambiguous_fail_is_not_confirmed_retry", 9, context.DeadlineExceeded, deliveryInconclusive, ErrStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := failedDeliveryOutcome(tc.attempts, tc.failErr, ErrTransport)
			if got.kind != tc.want || got.err != tc.wantErr {
				t.Fatal("confirmed retry, terminal dead and uncertain failure were conflated")
			}
		})
	}
}

func TestBatchFailureKeepsDistinctCauses(t *testing.T) {
	cases := []struct {
		err  error
		code string
	}{
		{context.DeadlineExceeded, "wg_dispatch_timeout"},
		{context.Canceled, "wg_dispatch_timeout"},
		{wireguardexec.ErrBusy, "wg_dispatch_busy"},
		{wireguardexec.ErrDenied, "wg_dispatch_denied"},
		{wireguardexec.ErrNative, "wg_dispatch_native"},
		{wireguardexec.ErrStorage, "wg_dispatch_material"},
		{wireguardexec.ErrInvalid, "wg_dispatch_invalid"},
		{localipc.ErrInvalid, "wg_dispatch_invalid"},
		{wgipc.ErrUnavailable, "wg_dispatch_unavailable"},
		{errors.New("other"), "wg_dispatch_transport"},
	}
	for _, tc := range cases {
		code, _ := batchFailure(tc.err)
		if code != tc.code {
			t.Fatalf("%v -> %s", tc.err, code)
		}
	}
}

func TestRestoreWantedPicksOnlyTheAskedPeers(t *testing.T) {
	d, _ := receiptFixture(t, "ensure")
	before := append([]byte(nil), d.Payload...)
	if !restoreWanted(d, nil) {
		t.Fatal("a full restore skipped a peer")
	}
	if !restoreWanted(d, map[[32]byte]bool{{9}: true}) {
		t.Fatal("the asked peer was skipped")
	}
	if restoreWanted(d, map[[32]byte]bool{{8}: true}) {
		t.Fatal("a peer that was not asked for was restored")
	}
	if !bytes.Equal(before, d.Payload) {
		t.Fatal("the stored payload was cleared")
	}
}
