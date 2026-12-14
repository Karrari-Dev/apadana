package nodesvc

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	ProbeInterval  = 20 * time.Second
	ProbeTimeout   = 1500 * time.Millisecond
	ProbeFailLimit = 3
	ProbeRecover   = 2
	ProbeGrace     = 180 * time.Second

	RecoveryProbeEvery = 3 * time.Second
	RecoveryProbeGap   = time.Second
)

var recoveryProbes = struct {
	sync.Mutex
	last map[int64]time.Time
}{last: map[int64]time.Time{}}

func takeRecoveryProbe(id int64, now time.Time) bool {
	recoveryProbes.Lock()
	defer recoveryProbes.Unlock()
	if last, ok := recoveryProbes.last[id]; ok && now.Sub(last) < RecoveryProbeEvery && now.After(last) {
		return false
	}
	recoveryProbes.last[id] = now
	return true
}

func waitProbe(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type ProbeInput struct {
	Allowed       bool
	FailStreak    int
	SuccessStreak int
	CreatedAt     time.Time
}

func NextProbe(prev ProbeInput, ok bool, now time.Time, egressFault bool) ProbeInput {
	if prev.CreatedAt.IsZero() {
		prev.CreatedAt = now
	}
	if egressFault {
		return ProbeInput{Allowed: true, FailStreak: 0, SuccessStreak: prev.SuccessStreak, CreatedAt: prev.CreatedAt}
	}
	grace := now.Sub(prev.CreatedAt) < ProbeGrace
	next := prev
	if ok {
		next.FailStreak = 0
		if prev.Allowed {
			if next.SuccessStreak < ProbeRecover {
				next.SuccessStreak = ProbeRecover
			}
		} else {
			next.SuccessStreak++
		}
	} else if !grace {
		next.SuccessStreak = 0
		if prev.Allowed {
			next.FailStreak++
		} else if next.FailStreak < ProbeFailLimit {
			next.FailStreak = ProbeFailLimit
		}
	}
	if prev.Allowed {
		next.Allowed = next.FailStreak < ProbeFailLimit
	} else {
		next.Allowed = next.SuccessStreak >= ProbeRecover
	}
	next.CreatedAt = prev.CreatedAt
	return next
}

func EgressFault(ok []bool) bool {
	if len(ok) == 0 {
		return false
	}
	for _, item := range ok {
		if item {
			return false
		}
	}
	return true
}

func Reachable(ctx context.Context, host string, port int) bool {
	if host == "" {
		return false
	}
	if port <= 0 {
		port = 22
	}
	dialer := net.Dialer{Timeout: ProbeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
