package daemonlog

import (
	"os"
	"time"
)

const (
	Limit = 4 << 20
	Every = time.Minute
)

func Cap(file *os.File, limit int64, every time.Duration, done <-chan struct{}) {
	if file == nil || limit < 1 || every <= 0 {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			info, err := file.Stat()
			if err == nil && info.Size() > limit {
				_ = file.Truncate(0)
			}
		}
	}
}
