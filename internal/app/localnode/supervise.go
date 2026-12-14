package localnode

import (
	"context"
	"fmt"
	"log"
	"time"
)

var superviseBackoff = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}

const superviseHealthy = time.Minute

func superviseLoop(ctx context.Context, name string, run func(context.Context) error) error {
	failures := 0
	for {
		started := time.Now()
		err := runGuarded(ctx, run)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(started) >= superviseHealthy {
			failures = 0
		}
		wait := superviseBackoff[min(failures, len(superviseBackoff)-1)]
		failures++
		log.Printf("%s stopped: %v; restarting in %s", name, err, wait)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func runGuarded(ctx context.Context, run func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	err = run(ctx)
	if err == nil {
		err = fmt.Errorf("returned without error")
	}
	return err
}
