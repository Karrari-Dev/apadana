package safeclock

import (
	"context"
	"time"
)

type Clock struct{ state *clockState }

func New(ctx context.Context, floorSeconds int64) (*Clock, error) {
	if ctx == nil || floorSeconds < 0 || floorSeconds > maxUnix {
		return nil, ErrClock
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	var floor time.Time
	if floorSeconds > 0 {
		floor = time.Unix(floorSeconds, 0).UTC()
		d := time.Until(floor)
		if d > time.Second {
			return nil, ErrClock
		}
		if d > 0 {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	state, e := newClock(floor)
	if e != nil {
		return nil, ErrClock
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return &Clock{state}, nil
}
func (c *Clock) Now() (time.Time, error) {
	if c == nil || c.state == nil {
		return time.Time{}, ErrClock
	}
	return c.state.Now()
}
