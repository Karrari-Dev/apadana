package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync/atomic"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
)

var (
	ErrInvalid         = errors.New("counter delivery configuration invalid")
	ErrBusy            = errors.New("counter delivery already in progress")
	ErrSource          = errors.New("counter delivery source failed")
	ErrDelivery        = errors.New("counter delivery was not confirmed")
	ErrAcknowledgement = errors.New("counter delivery acknowledgement failed")
)

type Source interface {
	PendingCounterBatch(context.Context, int) ([]journal.CounterFrame, error)
	AcknowledgeCounterBatch(context.Context, []accounting.Sample) error
}

type Sink interface {
	Deliver(context.Context, string, []accounting.Sample) ([]DeliveryReceipt, error)
}

type DeliveryReceipt struct{ Sample accounting.Sample }

type pumpState struct{ busy atomic.Bool }

type Pump struct {
	nodeID string
	source Source
	sink   Sink
	limit  int
	state  *pumpState
}

func (Pump) String() string                          { return "telemetry.Pump[redacted]" }
func (Pump) GoString() string                        { return "telemetry.Pump[redacted]" }
func (p Pump) Format(s fmt.State, _ rune)            { _, _ = io.WriteString(s, p.String()) }
func (DeliveryReceipt) String() string               { return "telemetry.DeliveryReceipt[redacted]" }
func (DeliveryReceipt) GoString() string             { return "telemetry.DeliveryReceipt[redacted]" }
func (r DeliveryReceipt) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, r.String()) }

func New(nodeID string, source Source, sink Sink, limit int) (*Pump, error) {
	if !command.ValidID(nodeID) || nilDependency(source) || nilDependency(sink) || limit < 1 || limit > 256 {
		return nil, ErrInvalid
	}
	return &Pump{nodeID: nodeID, source: source, sink: sink, limit: limit, state: &pumpState{}}, nil
}

func (p *Pump) Flush(ctx context.Context) (int, error) {
	if p == nil || ctx == nil || p.state == nil || p.source == nil || p.sink == nil {
		return 0, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !p.state.busy.CompareAndSwap(false, true) {
		return 0, ErrBusy
	}
	defer p.state.busy.Store(false)
	frames, err := p.source.PendingCounterBatch(ctx, p.limit)
	if err != nil {
		return 0, safeError(ctx, err, ErrSource)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(frames) > p.limit {
		return 0, ErrSource
	}
	if len(frames) == 0 {
		return 0, nil
	}
	expected := make([]accounting.Sample, 0, len(frames))
	byID := make(map[string]accounting.Sample, len(frames))
	for _, frame := range frames {
		if !validFrame(frame, p.nodeID) {
			return 0, ErrSource
		}
		if _, duplicate := byID[frame.Sample.Lifetime]; duplicate {
			return 0, ErrSource
		}
		byID[frame.Sample.Lifetime] = frame.Sample
		expected = append(expected, frame.Sample)
	}

	delivery := append([]accounting.Sample(nil), expected...)
	receipts, err := p.sink.Deliver(ctx, p.nodeID, delivery)
	if err != nil {
		return 0, safeError(ctx, err, ErrDelivery)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(receipts) != len(expected) {
		return 0, ErrDelivery
	}
	seen := make(map[string]bool, len(receipts))
	for _, receipt := range receipts {
		want, present := byID[receipt.Sample.Lifetime]
		if !present || seen[receipt.Sample.Lifetime] || receipt.Sample != want {
			return 0, ErrDelivery
		}
		seen[receipt.Sample.Lifetime] = true
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := p.source.AcknowledgeCounterBatch(ctx, expected); err != nil {
		return 0, safeError(ctx, err, ErrAcknowledgement)
	}
	return len(expected), nil
}

func validFrame(f journal.CounterFrame, nodeID string) bool {
	b, base, sample := f.Binding, f.Baseline, f.Sample
	if b.NodeID != nodeID || !command.ValidID(b.Lifetime) || !command.ValidID(b.UserID) || !command.ValidID(b.ResourceID) || b.Generation <= 0 || b.Protocol != "wireguard" ||
		base.Lifetime != b.Lifetime || base.Sequence != 1 || base.Terminal || base.UploadBytes < 0 || base.DownloadBytes < 0 || sample.Lifetime != b.Lifetime || sample.Sequence <= base.Sequence {
		return false
	}
	_, err := accounting.Advance(&base, sample)
	return err == nil
}

func nilDependency(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func safeError(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return fallback
}
