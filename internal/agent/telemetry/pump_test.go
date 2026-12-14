package telemetry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/journal"
)

const pumpTestNode = "11111111-1111-4111-8111-111111111111"
const pumpOtherNode = "22222222-2222-4222-8222-222222222222"
const pumpTestLifetime = "33333333-3333-4333-8333-333333333333"
const pumpOtherLifetime = "44444444-4444-4444-8444-444444444444"

type pumpTestSource struct {
	frames                 []journal.CounterFrame
	pendingError, ackError error
	pendingCalls, ackCalls int
	lastLimit              int
	acked                  []accounting.Sample
	ack                    func(context.Context, []accounting.Sample) error
}

func (s *pumpTestSource) PendingCounterBatch(_ context.Context, limit int) ([]journal.CounterFrame, error) {
	s.pendingCalls++
	s.lastLimit = limit
	return append([]journal.CounterFrame(nil), s.frames...), s.pendingError
}
func (s *pumpTestSource) AcknowledgeCounterBatch(ctx context.Context, in []accounting.Sample) error {
	s.ackCalls++
	s.acked = append([]accounting.Sample(nil), in...)
	if s.ack != nil {
		return s.ack(ctx, in)
	}
	return s.ackError
}

type pumpTestSink struct {
	calls   int
	nodeID  string
	deliver func(context.Context, string, []accounting.Sample) ([]DeliveryReceipt, error)
}

func (s *pumpTestSink) Deliver(ctx context.Context, node string, in []accounting.Sample) ([]DeliveryReceipt, error) {
	s.calls++
	s.nodeID = node
	if s.deliver != nil {
		return s.deliver(ctx, node, in)
	}
	return pumpReceipts(in), nil
}
func pumpReceipts(in []accounting.Sample) []DeliveryReceipt {
	out := make([]DeliveryReceipt, len(in))
	for i, v := range in {
		out[i] = DeliveryReceipt{Sample: v}
	}
	return out
}
func pumpFrame(lifetime string) journal.CounterFrame {
	return journal.CounterFrame{Binding: journal.CounterBinding{Lifetime: lifetime, NodeID: pumpTestNode, UserID: "55555555-5555-4555-8555-555555555555", ResourceID: "66666666-6666-4666-8666-666666666666", Generation: 1, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}, Sample: accounting.Sample{Lifetime: lifetime, Sequence: 2, UploadBytes: 150, DownloadBytes: 280}}
}
func newPumpTest(t *testing.T, frames ...journal.CounterFrame) (*Pump, *pumpTestSource, *pumpTestSink) {
	t.Helper()
	source := &pumpTestSource{frames: frames}
	sink := &pumpTestSink{}
	pump, err := New(pumpTestNode, source, sink, 256)
	if err != nil {
		t.Fatal("construct pump")
	}
	return pump, source, sink
}

func TestPumpEmptyAndExactDelivery(t *testing.T) {
	t.Run("empty_no_rpc_or_ack", func(t *testing.T) {
		p, s, k := newPumpTest(t)
		n, err := p.Flush(context.Background())
		if n != 0 || err != nil || s.pendingCalls != 1 || s.ackCalls != 0 || k.calls != 0 {
			t.Fatal("empty flush did work")
		}
	})
	t.Run("one_exact_ack", func(t *testing.T) {
		f := pumpFrame(pumpTestLifetime)
		p, s, k := newPumpTest(t, f)
		n, err := p.Flush(context.Background())
		if n != 1 || err != nil || s.pendingCalls != 1 || s.lastLimit != 256 || s.ackCalls != 1 || k.calls != 1 || k.nodeID != pumpTestNode || len(s.acked) != 1 || s.acked[0] != f.Sample {
			t.Fatal("wrong exact delivery")
		}
	})
	t.Run("reordered_receipts", func(t *testing.T) {
		a, b := pumpFrame(pumpTestLifetime), pumpFrame(pumpOtherLifetime)
		p, s, k := newPumpTest(t, a, b)
		k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
			return []DeliveryReceipt{{Sample: in[1]}, {Sample: in[0]}}, nil
		}
		n, err := p.Flush(context.Background())
		if n != 2 || err != nil || len(s.acked) != 2 || s.acked[0] != a.Sample || s.acked[1] != b.Sample {
			t.Fatal("reordered receipts not matched by exact identity")
		}
	})
}

func TestPumpConfigurationAndTypedNil(t *testing.T) {
	var source *pumpTestSource
	var sink *pumpTestSink
	cases := []struct {
		name, node string
		source     Source
		sink       Sink
		limit      int
	}{
		{"nil_source", pumpTestNode, nil, &pumpTestSink{}, 1},
		{"typed_nil_source", pumpTestNode, source, &pumpTestSink{}, 1},
		{"nil_sink", pumpTestNode, &pumpTestSource{}, nil, 1},
		{"typed_nil_sink", pumpTestNode, &pumpTestSource{}, sink, 1},
		{"invalid_node", "invalid", &pumpTestSource{}, &pumpTestSink{}, 1},
		{"uppercase_node", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", &pumpTestSource{}, &pumpTestSink{}, 1},
		{"zero_limit", pumpTestNode, &pumpTestSource{}, &pumpTestSink{}, 0},
		{"oversized_limit", pumpTestNode, &pumpTestSource{}, &pumpTestSink{}, 257},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, e := New(tc.node, tc.source, tc.sink, tc.limit)
			if p != nil || !errors.Is(e, ErrInvalid) {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
	for _, p := range []*Pump{nil, {}} {
		if n, e := p.Flush(context.Background()); n != 0 || !errors.Is(e, ErrInvalid) {
			t.Fatal("zero pump accepted")
		}
	}
}

func TestPumpRejectsInvalidSourceFrames(t *testing.T) {
	cases := []struct {
		name   string
		change func(*journal.CounterFrame)
	}{
		{"wrong_node", func(f *journal.CounterFrame) { f.Binding.NodeID = pumpOtherNode }},
		{"bad_user", func(f *journal.CounterFrame) { f.Binding.UserID = "bad" }},
		{"bad_resource", func(f *journal.CounterFrame) { f.Binding.ResourceID = "bad" }},
		{"bad_lifetime", func(f *journal.CounterFrame) { f.Binding.Lifetime = "bad" }},
		{"zero_generation", func(f *journal.CounterFrame) { f.Binding.Generation = 0 }},
		{"wrong_protocol", func(f *journal.CounterFrame) { f.Binding.Protocol = "openvpn" }},
		{"base_lifetime", func(f *journal.CounterFrame) { f.Baseline.Lifetime = pumpOtherLifetime }},
		{"base_sequence", func(f *journal.CounterFrame) { f.Baseline.Sequence = 2 }},
		{"base_terminal", func(f *journal.CounterFrame) { f.Baseline.Terminal = true }},
		{"base_negative", func(f *journal.CounterFrame) { f.Baseline.UploadBytes = -1 }},
		{"sample_lifetime", func(f *journal.CounterFrame) { f.Sample.Lifetime = pumpOtherLifetime }},
		{"sample_negative", func(f *journal.CounterFrame) { f.Sample.DownloadBytes = -1 }},
		{"sample_baseline_sequence", func(f *journal.CounterFrame) { f.Sample = f.Baseline }},
		{"sample_regression", func(f *journal.CounterFrame) { f.Sample.UploadBytes = 99 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := pumpFrame(pumpTestLifetime)
			tc.change(&f)
			p, s, k := newPumpTest(t, f)
			n, e := p.Flush(context.Background())
			if n != 0 || !errors.Is(e, ErrSource) || k.calls != 0 || s.ackCalls != 0 {
				t.Fatal("invalid source delivered/acked")
			}
		})
	}
	t.Run("duplicate_lifetime", func(t *testing.T) {
		f := pumpFrame(pumpTestLifetime)
		p, s, k := newPumpTest(t, f, f)
		n, e := p.Flush(context.Background())
		if n != 0 || !errors.Is(e, ErrSource) || k.calls != 0 || s.ackCalls != 0 {
			t.Fatal("duplicate source delivered")
		}
	})
	t.Run("source_over_limit", func(t *testing.T) {
		s, k := &pumpTestSource{frames: []journal.CounterFrame{pumpFrame(pumpTestLifetime), pumpFrame(pumpOtherLifetime)}}, &pumpTestSink{}
		p, e := New(pumpTestNode, s, k, 1)
		if e != nil {
			t.Fatal("construct")
		}
		n, e := p.Flush(context.Background())
		if n != 0 || !errors.Is(e, ErrSource) || k.calls != 0 || s.ackCalls != 0 {
			t.Fatal("source exceeded batch budget")
		}
	})
}

func TestPumpRejectsMalformedOrUncertainReceipts(t *testing.T) {
	cases := []struct {
		name     string
		receipts func([]accounting.Sample) []DeliveryReceipt
	}{
		{"missing", func(in []accounting.Sample) []DeliveryReceipt { return pumpReceipts(in[:1]) }},
		{"extra", func(in []accounting.Sample) []DeliveryReceipt {
			return append(pumpReceipts(in), DeliveryReceipt{Sample: pumpFrame("77777777-7777-4777-8777-777777777777").Sample})
		}},
		{"duplicate", func(in []accounting.Sample) []DeliveryReceipt {
			return []DeliveryReceipt{{Sample: in[0]}, {Sample: in[0]}}
		}},
		{"wrong_sequence", func(in []accounting.Sample) []DeliveryReceipt {
			out := pumpReceipts(in)
			out[0].Sample.Sequence++
			return out
		}},
		{"wrong_upload", func(in []accounting.Sample) []DeliveryReceipt {
			out := pumpReceipts(in)
			out[0].Sample.UploadBytes++
			return out
		}},
		{"wrong_download", func(in []accounting.Sample) []DeliveryReceipt {
			out := pumpReceipts(in)
			out[0].Sample.DownloadBytes++
			return out
		}},
		{"wrong_terminal", func(in []accounting.Sample) []DeliveryReceipt {
			out := pumpReceipts(in)
			out[0].Sample.Terminal = true
			return out
		}},
		{"wrong_lifetime", func(in []accounting.Sample) []DeliveryReceipt {
			out := pumpReceipts(in)
			out[0].Sample.Lifetime = "77777777-7777-4777-8777-777777777777"
			return out
		}},
		{"empty", func(_ []accounting.Sample) []DeliveryReceipt { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, s, k := newPumpTest(t, pumpFrame(pumpTestLifetime), pumpFrame(pumpOtherLifetime))
			k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
				return tc.receipts(in), nil
			}
			n, e := p.Flush(context.Background())
			if n != 0 || !errors.Is(e, ErrDelivery) || s.ackCalls != 0 || k.calls != 1 {
				t.Fatal("malformed delivery ACKed")
			}
		})
	}
	t.Run("error_with_receipts", func(t *testing.T) {
		p, s, k := newPumpTest(t, pumpFrame(pumpTestLifetime))
		k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
			return pumpReceipts(in), errors.New("synthetic-private-message")
		}
		n, e := p.Flush(context.Background())
		if n != 0 || !errors.Is(e, ErrDelivery) || s.ackCalls != 0 || strings.Contains(e.Error(), "synthetic-private-message") {
			t.Fatal("uncertain delivery acknowledged or exposed")
		}
	})
	t.Run("sink_mutates_argument", func(t *testing.T) {
		p, s, k := newPumpTest(t, pumpFrame(pumpTestLifetime))
		k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
			in[0].UploadBytes++
			return pumpReceipts(in), nil
		}
		n, e := p.Flush(context.Background())
		if n != 0 || !errors.Is(e, ErrDelivery) || s.ackCalls != 0 {
			t.Fatal("mutated delivery sample trusted")
		}
	})
}

func TestPumpAcknowledgementFailurePreservesFrozenReplay(t *testing.T) {
	f := pumpFrame(pumpTestLifetime)
	p, s, k := newPumpTest(t, f)
	s.ackError = errors.New("synthetic-private-ack")
	var checkpoint *accounting.Sample
	var total accounting.Credit
	k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
		r, e := accounting.Advance(checkpoint, in[0])
		if e != nil {
			return nil, e
		}
		owned := r.Checkpoint
		checkpoint = &owned
		total.UploadBytes += r.Credit.UploadBytes
		total.DownloadBytes += r.Credit.DownloadBytes
		return pumpReceipts(in), nil
	}

	base := f.Baseline
	checkpoint = &base
	n, e := p.Flush(context.Background())
	if n != 0 || !errors.Is(e, ErrAcknowledgement) || strings.Contains(e.Error(), "synthetic-private-ack") {
		t.Fatal("ack failure not sanitized")
	}
	s.ackError = nil
	n, e = p.Flush(context.Background())
	if n != 1 || e != nil || k.calls != 2 || s.ackCalls != 2 || s.acked[0] != f.Sample || total != (accounting.Credit{UploadBytes: 50, DownloadBytes: 80}) {
		t.Fatal("frozen retry double credited")
	}
}

func TestPumpLatestDuringDeliveryAndMaximumBatch(t *testing.T) {
	t.Run("latest_survives_old_ack", func(t *testing.T) {
		old := pumpFrame(pumpTestLifetime)
		p, source, sink := newPumpTest(t, old)
		latest := old.Sample
		latest.Sequence++
		latest.UploadBytes += 20
		latest.DownloadBytes += 30
		sink.deliver = func(_ context.Context, _ string, samples []accounting.Sample) ([]DeliveryReceipt, error) {
			source.frames[0].Sample = latest
			return pumpReceipts(samples), nil
		}
		source.ack = func(_ context.Context, samples []accounting.Sample) error {
			if len(samples) != 1 || samples[0] != old.Sample {
				t.Fatal("ACK followed latest instead of exact delivered sample")
			}
			return nil
		}
		if count, err := p.Flush(context.Background()); count != 1 || err != nil || source.frames[0].Sample != latest {
			t.Fatal("sample during delivery lost")
		}
	})
	t.Run("full_batch_one_rpc_one_ack", func(t *testing.T) {
		frames := make([]journal.CounterFrame, 256)
		for i := range frames {
			frames[i] = pumpFrame(fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", i))
		}
		p, source, sink := newPumpTest(t, frames...)
		if count, err := p.Flush(context.Background()); count != 256 || err != nil || sink.calls != 1 || source.ackCalls != 1 || len(source.acked) != 256 {
			t.Fatal("maximum batch not delivered in one bounded call")
		}
	})
}

func TestPumpContextAndErrors(t *testing.T) {
	t.Run("nil_context", func(t *testing.T) {
		p, s, k := newPumpTest(t)
		n, e := p.Flush(nil)
		if n != 0 || !errors.Is(e, ErrInvalid) || s.pendingCalls != 0 || k.calls != 0 {
			t.Fatal("nil context accepted")
		}
	})
	t.Run("cancel_before_read", func(t *testing.T) {
		p, s, k := newPumpTest(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		n, e := p.Flush(ctx)
		if n != 0 || !errors.Is(e, context.Canceled) || s.pendingCalls != 0 || k.calls != 0 {
			t.Fatal("cancel ignored")
		}
	})
	t.Run("deadline_before_read", func(t *testing.T) {
		p, _, _ := newPumpTest(t)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if _, e := p.Flush(ctx); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal("deadline not preserved")
		}
	})
	t.Run("source_error", func(t *testing.T) {
		p, s, k := newPumpTest(t)
		s.pendingError = errors.New("synthetic-private-source")
		n, e := p.Flush(context.Background())
		if n != 0 || !errors.Is(e, ErrSource) || strings.Contains(e.Error(), "synthetic-private-source") || k.calls != 0 || s.ackCalls != 0 {
			t.Fatal("source failure leaked")
		}
	})
	for _, stage := range []string{"source", "sink", "ack"} {
		for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded} {
			t.Run(stage+"_"+sentinel.Error(), func(t *testing.T) {
				p, s, k := newPumpTest(t, pumpFrame(pumpTestLifetime))
				wrapped := errors.Join(sentinel, errors.New("synthetic-private-context"))
				switch stage {
				case "source":
					s.pendingError = wrapped
				case "sink":
					k.deliver = func(context.Context, string, []accounting.Sample) ([]DeliveryReceipt, error) { return nil, wrapped }
				case "ack":
					s.ackError = wrapped
				}
				n, e := p.Flush(context.Background())
				if n != 0 || e != sentinel || strings.Contains(e.Error(), "synthetic-private-context") {
					t.Fatal("context chain leaked or lost")
				}
			})
		}
	}
	t.Run("cancel_after_delivery", func(t *testing.T) {
		p, s, k := newPumpTest(t, pumpFrame(pumpTestLifetime))
		ctx, cancel := context.WithCancel(context.Background())
		k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
			cancel()
			return pumpReceipts(in), nil
		}
		n, e := p.Flush(ctx)
		if n != 0 || !errors.Is(e, context.Canceled) || s.ackCalls != 0 {
			t.Fatal("cancelled delivery acknowledged")
		}
	})
}

func TestPumpSingleFlightAndNoHiddenRetry(t *testing.T) {
	p, _, k := newPumpTest(t, pumpFrame(pumpTestLifetime))
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	k.deliver = func(_ context.Context, _ string, in []accounting.Sample) ([]DeliveryReceipt, error) {
		calls.Add(1)
		close(started)
		<-release
		return pumpReceipts(in), nil
	}
	done := make(chan error, 1)
	go func() { _, err := p.Flush(context.Background()); done <- err }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("delivery not started")
	}
	n, e := p.Flush(context.Background())
	if n != 0 || !errors.Is(e, ErrBusy) {
		close(release)
		<-done
		t.Fatal("concurrent flush was queued")
	}
	copied := *p
	if n, err := copied.Flush(context.Background()); n != 0 || !errors.Is(err, ErrBusy) {
		close(release)
		<-done
		t.Fatal("copied pump bypassed shared admission")
	}
	close(release)
	if e := <-done; e != nil || calls.Load() != 1 {
		t.Fatal("single flush retried")
	}

	k.deliver = func(context.Context, string, []accounting.Sample) ([]DeliveryReceipt, error) {
		return nil, errors.New("failed")
	}
	if _, e = p.Flush(context.Background()); !errors.Is(e, ErrDelivery) {
		t.Fatal("busy not released")
	}
	if _, e = p.Flush(context.Background()); !errors.Is(e, ErrDelivery) {
		t.Fatal("failure leaked admission")
	}
}

func TestPumpFormattingRedactsMetadata(t *testing.T) {
	p, _, _ := newPumpTest(t, pumpFrame(pumpTestLifetime))
	receipt := DeliveryReceipt{Sample: pumpFrame(pumpTestLifetime).Sample}
	for _, value := range []any{p, *p, receipt, &receipt} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			out := fmt.Sprintf(verb, value)
			if !strings.Contains(out, "redacted") || strings.Contains(out, pumpTestNode) || strings.Contains(out, pumpTestLifetime) {
				t.Fatal("metadata leaked by formatter")
			}
		}
	}
	for _, s := range []string{p.GoString(), receipt.GoString()} {
		if !strings.Contains(s, "redacted") {
			t.Fatal("direct formatting leaked")
		}
	}
}
