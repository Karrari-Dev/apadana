package apikey

import (
	"sync"
	"time"
)

type limiter struct {
	mu   sync.Mutex
	hits map[int64][]time.Time
}

func newLimiter() *limiter {
	return &limiter{hits: map[int64][]time.Time{}}
}

func (l *limiter) allow(id int64, limit int, now time.Time) bool {
	if l == nil || id < 1 {
		return false
	}
	if limit < 1 {
		limit = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	for key, stamps := range l.hits {
		live := stamps[:0]
		for _, stamp := range stamps {
			if !stamp.Before(cutoff) {
				live = append(live, stamp)
			}
		}
		if len(live) == 0 {
			delete(l.hits, key)
			continue
		}
		l.hits[key] = live
	}
	if _, ok := l.hits[id]; !ok && len(l.hits) >= 512 {
		return false
	}
	stamps := l.hits[id]
	live := stamps[:0]
	for _, stamp := range stamps {
		if !stamp.Before(cutoff) {
			live = append(live, stamp)
		}
	}
	if len(live) >= limit {
		l.hits[id] = live
		return false
	}
	l.hits[id] = append(live, now)
	return true
}
