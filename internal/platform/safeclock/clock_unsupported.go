//go:build !linux

package safeclock

import "time"

func readClock() (time.Time, time.Duration, error) {
	return time.Time{}, 0, ErrClock
}
