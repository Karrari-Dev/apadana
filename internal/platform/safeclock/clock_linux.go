//go:build linux

package safeclock

import (
	"math"
	"time"

	"golang.org/x/sys/unix"
)

func readClock() (time.Time, time.Duration, error) {
	var value unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &value) != nil || value.Sec < 0 || value.Nsec < 0 || value.Nsec >= int64(time.Second) || value.Sec > math.MaxInt64/int64(time.Second) {
		return time.Time{}, 0, ErrClock
	}
	nanos := value.Sec * int64(time.Second)
	if value.Nsec > math.MaxInt64-nanos {
		return time.Time{}, 0, ErrClock
	}
	return time.Now(), time.Duration(nanos + value.Nsec), nil
}
