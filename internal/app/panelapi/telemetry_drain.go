package panelapi

import (
	"apadana.local/apadana/internal/agent/telemetry"
	"context"
	"runtime"
	"time"
)

const counterDeliveryLimit = 96
const counterDrainBatches = 8

type counterDrainResult struct {
	Batches, Frames int
	Empty           bool
}

func drainTelemetryCounters(ctx context.Context, pump *telemetry.Pump) (counterDrainResult, error) {
	var r counterDrainResult
	if ctx == nil || pump == nil {
		return r, ErrConfig
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for range counterDrainBatches {
		if e := short.Err(); e != nil {
			return r, e
		}
		n, e := pump.Flush(short)
		r.Batches++
		if e != nil {
			return r, e
		}
		r.Frames += n
		if n == 0 {
			r.Empty = true
			return r, nil
		}
		runtime.Gosched()
	}
	return r, nil
}
