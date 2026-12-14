package safeclock

import (
	"errors"
	"sync"
	"time"
)

var ErrClock = errors.New("operational clock unavailable")

const maxUnix int64 = 253402300799

type clockState struct {
	mu          sync.Mutex
	source      func() (time.Time, time.Duration, error)
	startWall   time.Time
	startBoot   time.Duration
	lastBoot    time.Duration
	effective   time.Time
	initialized bool
	unsafe      bool
}

func validWall(value time.Time) bool {
	return !value.IsZero() && value.After(time.Unix(0, 0)) && !value.After(time.Unix(maxUnix, 0))
}

func newClock(floor time.Time) (*clockState, error) {
	return newClockWithSource(floor, readClock)
}

func newClockWithSource(floor time.Time, source func() (time.Time, time.Duration, error)) (*clockState, error) {
	if source == nil || !floor.IsZero() && !validWall(floor) {
		return nil, ErrClock
	}
	wall, boot, err := source()
	wall = wall.UTC()
	if err != nil || !validWall(wall) || boot < 0 || !floor.IsZero() && wall.Before(floor) {
		return nil, ErrClock
	}
	return &clockState{source: source, startWall: wall, startBoot: boot, lastBoot: boot, effective: wall, initialized: true}, nil
}

func (c *clockState) Now() (time.Time, error) {
	if c == nil {
		return time.Time{}, ErrClock
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unsafe || !c.initialized || c.source == nil {
		c.unsafe = true
		return time.Time{}, ErrClock
	}
	wall, boot, err := c.source()
	wall = wall.UTC()
	if err != nil || !validWall(wall) || boot < c.startBoot || boot < c.lastBoot || boot < 0 {
		c.unsafe = true
		return time.Time{}, ErrClock
	}

	elapsed := c.startWall.Add(boot - c.startBoot)
	if !validWall(elapsed) {
		c.unsafe = true
		return time.Time{}, ErrClock
	}
	if wall.After(c.effective) {
		c.effective = wall
	}
	if elapsed.After(c.effective) {
		c.effective = elapsed
	}
	c.lastBoot = boot
	return c.effective, nil
}
