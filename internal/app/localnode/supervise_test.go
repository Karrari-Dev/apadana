package localnode

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestSuperviseLoopRestartsAfterErrorsAndPanics(t *testing.T) {
	saved := superviseBackoff
	superviseBackoff = []time.Duration{time.Millisecond}
	defer func() { superviseBackoff = saved }()
	ctx, cancel := context.WithCancel(context.Background())
	var runs atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- superviseLoop(ctx, "test loop", func(ctx context.Context) error {
			switch runs.Add(1) {
			case 1:
				return errors.New("renew failed")
			case 2:
				panic("broken")
			case 3:
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() < 4 {
		if time.Now().After(deadline) {
			t.Fatal("loop was not restarted", runs.Load())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSuperviseLoopStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var runs atomic.Int32
	if err := superviseLoop(ctx, "test loop", func(context.Context) error { runs.Add(1); return errors.New("x") }); !errors.Is(err, context.Canceled) || runs.Load() != 1 {
		t.Fatal(err, runs.Load())
	}
}
