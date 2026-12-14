//go:build !linux

package wgpolicykernel

import (
	"context"
	"time"

	"apadana.local/apadana/internal/platform/wgnative"
)

func New(context.Context, Config) (*Driver, error) { return nil, ErrUnsupported }
func CaptureClock(time.Time) (ClockSample, error)  { return ClockSample{}, ErrUnsupported }
func RetireBootOwnership(context.Context, Config, string, string, wgnative.MutationGuard) error {
	return ErrUnsupported
}
