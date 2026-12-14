package safeclock

import (
	"context"
	"errors"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var clockTestWall = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

type clockReading struct {
	wall time.Time
	boot time.Duration
	err  error
}

func clockSequence(t *testing.T, readings ...clockReading) (func() (time.Time, time.Duration, error), *int) {
	t.Helper()
	calls := 0
	return func() (time.Time, time.Duration, error) {
		if calls >= len(readings) {
			t.Fatal("clock source called beyond deterministic fixture")
		}
		value := readings[calls]
		calls++
		return value.wall, value.boot, value.err
	}, &calls
}

func TestRuntimeClockConstructorBounds(t *testing.T) {
	maximum := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	for _, test := range []struct {
		name  string
		floor time.Time
		value clockReading
		valid bool
	}{
		{"fresh_zero_floor", time.Time{}, clockReading{clockTestWall, 0, nil}, true},
		{"floor_older", clockTestWall.Add(-time.Hour), clockReading{clockTestWall, time.Hour, nil}, true},
		{"floor_equal", clockTestWall, clockReading{clockTestWall, time.Hour, nil}, true},
		{"floor_newer_refused", clockTestWall.Add(time.Nanosecond), clockReading{clockTestWall, time.Hour, nil}, false},
		{"zero_wall", time.Time{}, clockReading{time.Time{}, time.Hour, nil}, false},
		{"negative_wall", time.Time{}, clockReading{time.Unix(-1, 0), time.Hour, nil}, false},
		{"epoch_wall", time.Time{}, clockReading{time.Unix(0, 0), time.Hour, nil}, false},
		{"wall_above_maximum", time.Time{}, clockReading{maximum.Add(time.Nanosecond), time.Hour, nil}, false},
		{"wall_maximum", time.Time{}, clockReading{maximum, time.Hour, nil}, true},
		{"negative_boot", time.Time{}, clockReading{clockTestWall, -time.Nanosecond, nil}, false},
		{"source_error", time.Time{}, clockReading{clockTestWall, time.Hour, errors.New("synthetic raw source error")}, false},
		{"invalid_nonzero_floor", time.Unix(-1, 0), clockReading{clockTestWall, time.Hour, nil}, false},
		{"floor_above_maximum", maximum.Add(time.Nanosecond), clockReading{clockTestWall, time.Hour, nil}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source, calls := clockSequence(t, test.value)
			clock, err := newClockWithSource(test.floor, source)
			if test.valid {
				if err != nil || clock == nil || *calls != 1 {
					t.Fatal("valid clock constructor failed")
				}
			} else if err != ErrClock || clock != nil {
				t.Fatal("unsafe clock constructor did not fail closed with fixed sentinel")
			}
		})
	}
}

func TestRuntimeClockNilAndZeroFailClosed(t *testing.T) {
	if clock, err := newClockWithSource(time.Time{}, nil); clock != nil || err != ErrClock {
		t.Fatal("nil source accepted")
	}
	for _, clock := range []*clockState{nil, new(clockState)} {
		if now, err := clock.Now(); !now.IsZero() || err != ErrClock {
			t.Fatal("nil/zero runtime clock returned positive time")
		}
	}
}

func TestRuntimeClockEffectiveTime(t *testing.T) {
	for _, test := range []struct {
		name string
		next clockReading
		want time.Time
	}{
		{"unchanged", clockReading{clockTestWall, time.Hour, nil}, clockTestWall},
		{"wall_backward", clockReading{clockTestWall.Add(-time.Hour), time.Hour, nil}, clockTestWall},
		{"boot_advances_despite_wall_rollback", clockReading{clockTestWall.Add(-time.Hour), time.Hour + 17*time.Second, nil}, clockTestWall.Add(17 * time.Second)},
		{"current_wall_ahead", clockReading{clockTestWall.Add(time.Minute), time.Hour + time.Second, nil}, clockTestWall.Add(time.Minute)},
		{"suspend_like_leap", clockReading{clockTestWall, 25 * time.Hour, nil}, clockTestWall.Add(24 * time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			source, _ := clockSequence(t, clockReading{clockTestWall, time.Hour, nil}, test.next)
			clock, err := newClockWithSource(time.Time{}, source)
			if err != nil {
				t.Fatal("constructor failed")
			}
			now, err := clock.Now()
			if err != nil || !now.Equal(test.want) || now.Location() != time.UTC {
				t.Fatal("effective clock did not conservatively combine wall and BOOTTIME")
			}
		})
	}
}

func TestRuntimeClockForwardJumpCannotBeUndone(t *testing.T) {
	source, _ := clockSequence(t,
		clockReading{clockTestWall, time.Hour, nil},
		clockReading{clockTestWall.Add(24 * time.Hour), time.Hour + time.Second, nil},
		clockReading{clockTestWall, time.Hour + 2*time.Second, nil})
	clock, err := newClockWithSource(time.Time{}, source)
	if err != nil {
		t.Fatal("constructor failed")
	}
	jumped, first := clock.Now()
	rolledBack, second := clock.Now()
	if first != nil || second != nil || !jumped.Equal(clockTestWall.Add(24*time.Hour)) || !rolledBack.Equal(jumped) {
		t.Fatal("wall correction extended a previously reached user deadline")
	}
}

func TestRuntimeClockUnsafeStateIsSticky(t *testing.T) {
	maximum := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	for _, test := range []struct {
		name string
		bad  clockReading
	}{
		{"boot_regression", clockReading{clockTestWall, time.Hour - time.Nanosecond, nil}},
		{"negative_boot", clockReading{clockTestWall, -time.Nanosecond, nil}},
		{"zero_wall", clockReading{time.Time{}, time.Hour, nil}},
		{"invalid_wall_range", clockReading{maximum.Add(time.Nanosecond), time.Hour, nil}},
		{"source_error_redacted", clockReading{clockTestWall, time.Hour, errors.New("raw synthetic source detail must not escape")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			source, calls := clockSequence(t, clockReading{clockTestWall, time.Hour, nil}, test.bad,
				clockReading{clockTestWall.Add(time.Hour), 2 * time.Hour, nil})
			clock, err := newClockWithSource(time.Time{}, source)
			if err != nil {
				t.Fatal("constructor failed")
			}
			for i := 0; i < 3; i++ {
				now, err := clock.Now()
				if !now.IsZero() || err != ErrClock || strings.Contains(err.Error(), "synthetic") {
					t.Fatal("unsafe instance returned positive time or leaked source error")
				}
			}
			if *calls != 2 {
				t.Fatal("unsafe clock retried its source into a positive snapshot")
			}
		})
	}
}

func TestRuntimeClockRegressionAfterProgressRefused(t *testing.T) {
	source, _ := clockSequence(t, clockReading{clockTestWall, time.Hour, nil},
		clockReading{clockTestWall, time.Hour + time.Second, nil},
		clockReading{clockTestWall, time.Hour, nil})
	clock, err := newClockWithSource(time.Time{}, source)
	if err != nil {
		t.Fatal("constructor failed")
	}
	if _, err := clock.Now(); err != nil {
		t.Fatal("valid progression failed")
	}
	if now, err := clock.Now(); !now.IsZero() || err != ErrClock {
		t.Fatal("regression above startup boot value was not rejected")
	}
}

func TestRuntimeClockEffectiveOverflowRefused(t *testing.T) {
	maximum := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	source, calls := clockSequence(t, clockReading{maximum, 0, nil},
		clockReading{maximum, time.Duration(math.MaxInt64), nil})
	clock, err := newClockWithSource(time.Time{}, source)
	if err != nil {
		t.Fatal("constructor failed")
	}
	for i := 0; i < 2; i++ {
		if now, err := clock.Now(); !now.IsZero() || err != ErrClock {
			t.Fatal("elapsed time escaped the bounded supported wall range")
		}
	}
	if *calls != 2 {
		t.Fatal("overflow clock retried")
	}
}

func TestRuntimeClockConcurrentNow(t *testing.T) {
	const workers, iterations = 32, 20
	sequence := time.Duration(0)
	clock, err := newClockWithSource(time.Time{}, func() (time.Time, time.Duration, error) {
		sequence++
		return clockTestWall, sequence, nil
	})
	if err != nil {
		t.Fatal("constructor failed")
	}
	start := make(chan struct{})
	results := make(chan time.Time, workers*iterations)
	failed := make(chan struct{}, workers)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			previous := clockTestWall
			for j := 0; j < iterations; j++ {
				now, err := clock.Now()
				if err != nil || now.Before(previous) {
					failed <- struct{}{}
					return
				}
				previous = now
				results <- now
			}
		}()
	}
	close(start)
	group.Wait()
	close(results)
	if len(failed) != 0 || len(results) != workers*iterations {
		t.Fatal("concurrent Now failed or regressed within a caller")
	}
	seen := make(map[time.Duration]bool)
	for value := range results {
		delta := value.Sub(clockTestWall)
		if delta < 1 || delta > workers*iterations || seen[delta] {
			t.Fatal("concurrent clock calls were not serialized exactly once")
		}
		seen[delta] = true
	}
}

func TestRuntimeClockDeadlineEqualityIsExpired(t *testing.T) {
	source, _ := clockSequence(t, clockReading{clockTestWall, 0, nil},
		clockReading{clockTestWall, time.Minute, nil})
	clock, err := newClockWithSource(time.Time{}, source)
	if err != nil {
		t.Fatal("constructor failed")
	}
	now, err := clock.Now()
	deadline := clockTestWall.Add(time.Minute)
	if err != nil || now.Before(deadline) || !now.Equal(deadline) {
		t.Fatal("deadline equality was treated as valid instead of now.Before(deadline)")
	}
}

func TestRuntimeClockProductionPlatformBoundary(t *testing.T) {
	clock, err := newClock(time.Time{})
	if runtime.GOOS != "linux" {
		if clock != nil || err != ErrClock {
			t.Fatal("unsupported production clock did not fail closed")
		}
		return
	}
	if err != nil || clock == nil {
		t.Fatal("Linux CLOCK_BOOTTIME source unavailable")
	}
	first, err := clock.Now()
	if err != nil || first.IsZero() {
		t.Fatal("Linux production clock cannot provide bounded current time")
	}
	second, err := clock.Now()
	if err != nil || second.Before(first) {
		t.Fatal("Linux production clock regressed")
	}
}

func TestOperationalClockPublicConstructorRejectsInvalidAndCanceled(t *testing.T) {
	for _, floor := range []int64{-1, maxUnix + 1} {
		if c, e := New(context.Background(), floor); c != nil || e != ErrClock {
			t.Fatal("invalid public clock floor")
		}
	}
	if c, e := New(nil, 0); c != nil || e != ErrClock {
		t.Fatal("nil context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c, e := New(ctx, 0); c != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled public clock")
	}
	var c *Clock
	if _, e := c.Now(); e != ErrClock {
		t.Fatal("nil clock")
	}
	if _, e := (&Clock{}).Now(); e != ErrClock {
		t.Fatal("zero clock")
	}
}
