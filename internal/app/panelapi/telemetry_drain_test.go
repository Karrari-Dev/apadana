package panelapi

import (
	"apadana.local/apadana/internal/agent/telemetry"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/journal"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

type drainSource struct {
	total, acked, calls, lastLimit int
	err, ackErr                    error
	afterACK                       func()
	block                          bool
}

const drainNode = "11111111-1111-4111-8111-111111111111"

func (s *drainSource) PendingCounterBatch(ctx context.Context, limit int) ([]journal.CounterFrame, error) {
	s.calls++
	s.lastLimit = limit
	if s.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	n := min(limit, s.total-s.acked)
	out := make([]journal.CounterFrame, n)
	for i := range out {
		id := fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", s.acked+i+1)
		out[i] = journal.CounterFrame{Binding: journal.CounterBinding{Lifetime: id, NodeID: drainNode, UserID: "22222222-2222-4222-8222-222222222222", ResourceID: id, Generation: 1, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: id, Sequence: 1}, Sample: accounting.Sample{Lifetime: id, Sequence: 2, UploadBytes: 1}}
	}
	return out, nil
}
func (s *drainSource) AcknowledgeCounterBatch(ctx context.Context, v []accounting.Sample) error {
	if s.ackErr != nil {
		return s.ackErr
	}
	s.acked += len(v)
	if s.afterACK != nil {
		s.afterACK()
	}
	return ctx.Err()
}

type drainSink struct{ calls int }

func (s *drainSink) Deliver(_ context.Context, node string, v []accounting.Sample) ([]telemetry.DeliveryReceipt, error) {
	s.calls++
	if node != drainNode {
		return nil, errors.New("wrong synthetic node")
	}
	out := make([]telemetry.DeliveryReceipt, len(v))
	for i, s := range v {
		out[i] = telemetry.DeliveryReceipt{Sample: s}
	}
	return out, nil
}
func drainPump(t *testing.T, s *drainSource) (*telemetry.Pump, *drainSink) {
	t.Helper()
	sink := &drainSink{}
	p, e := telemetry.New(drainNode, s, sink, counterDeliveryLimit)
	if e != nil {
		t.Fatal("synthetic pump invalid")
	}
	return p, sink
}

func TestPanelTelemetryDrainEmptyAndShortPage(t *testing.T) {
	for _, n := range []int{0, 3} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s := &drainSource{total: n}
			p, sink := drainPump(t, s)
			r, e := drainTelemetryCounters(context.Background(), p)
			wantCalls := 1
			if n > 0 {
				wantCalls = 2
			}
			if e != nil || !r.Empty || r.Frames != n || r.Batches != wantCalls || s.acked != n || sink.calls > 1 || s.lastLimit != 96 {
				t.Fatal("empty/short source was polled indefinitely or lost ACK")
			}
		})
	}
}
func TestPanelTelemetryDrainBacklogBoundAndNextCycle(t *testing.T) {
	s := &drainSource{total: 1000}
	p, _ := drainPump(t, s)
	r, e := drainTelemetryCounters(context.Background(), p)
	if e != nil || r.Empty || r.Batches != 8 || r.Frames != 768 || s.acked != 768 {
		t.Fatal("bounded cycle overran eight batches or dropped backlog")
	}
	r, e = drainTelemetryCounters(context.Background(), p)
	if e != nil || !r.Empty || r.Frames != 232 || s.acked != 1000 || r.Batches > 8 {
		t.Fatal("next cycle failed to drain retained backlog")
	}
}
func TestPanelTelemetryDrainCancellationAtBatchBoundary(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &drainSource{total: 1000, afterACK: cancel}
	p, _ := drainPump(t, s)
	r, e := drainTelemetryCounters(ctx, p)
	if !errors.Is(e, context.Canceled) || s.calls != 1 || r.Batches != 1 || s.acked != 96 {
		t.Fatal("cancelled cycle kept consuming batches")
	}
}
func TestPanelTelemetryDrainContextBudgetAndErrors(t *testing.T) {
	t.Run("blocked-source", func(t *testing.T) {
		s := &drainSource{block: true}
		p, _ := drainPump(t, s)
		start := time.Now()
		r, e := drainTelemetryCounters(context.Background(), p)
		if !errors.Is(e, context.DeadlineExceeded) || r.Batches != 1 || time.Since(start) > 2*time.Second {
			t.Fatal("counter source exceeded bounded cycle")
		}
	})
	for _, name := range []string{"source", "ack"} {
		t.Run(name, func(t *testing.T) {
			s := &drainSource{total: 1000}
			if name == "source" {
				s.err = errors.New("synthetic source failure")
			} else {
				s.ackErr = errors.New("synthetic ACK failure")
			}
			p, _ := drainPump(t, s)
			r, e := drainTelemetryCounters(context.Background(), p)
			if e == nil || s.calls != 1 || s.acked != 0 || r.Frames != 0 {
				t.Fatal("failed flush retried internally or reported ACK")
			}
		})
	}
	if _, e := drainTelemetryCounters(nil, nil); !errors.Is(e, ErrConfig) {
		t.Fatal("nil cycle accepted")
	}
}
