package wireguardexec

import (
	"apadana.local/apadana/internal/platform/wgnative"
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

const policyNativeWriteBudget = 2 * time.Second

type PolicyRuntimeLease struct{ state *policyRuntimeLeaseState }
type policyRuntimeLeaseState struct {
	owner    *localAuthorityState
	until    time.Time
	once     sync.Once
	released bool
}

func (PolicyRuntimeLease) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wireguardexec.PolicyRuntimeLease[redacted]")
}
func (PolicyRuntimeLease) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (a *LocalAuthority) AcquirePolicyRuntime(ctx context.Context) (*PolicyRuntimeLease, error) {
	now, e := a.ObserveClock(ctx)
	if e != nil {
		return nil, e
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if s.policyActive >= 16 {
		return nil, ErrBusy
	}
	s.policyActive++
	return &PolicyRuntimeLease{&policyRuntimeLeaseState{owner: s, until: now.Add(8 * time.Second)}}, nil
}
func (l *PolicyRuntimeLease) Clock(ctx context.Context) (time.Time, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return time.Time{}, e
	}
	if l == nil || l.state == nil {
		return time.Time{}, ErrInvalid
	}
	v := l.state
	v.owner.mu.Lock()
	defer v.owner.mu.Unlock()
	if v.released || v.owner.closed {
		return time.Time{}, ErrDenied
	}
	now, e := v.owner.now()
	if e != nil || !now.Before(v.until) {
		return time.Time{}, ErrDenied
	}
	return now, nil
}
func (l *PolicyRuntimeLease) GuardFor(ttl time.Duration) (wgnative.MutationGuard, error) {
	if ttl <= 0 || ttl > 5*time.Second {
		return nil, ErrInvalid
	}
	if _, e := l.Clock(context.Background()); e != nil {
		return nil, e
	}
	return func(ctx context.Context) error {
		now, e := l.Clock(ctx)
		if e != nil {
			return e
		}
		if now.Add(ttl + policyNativeWriteBudget).After(l.state.until) {
			return ErrDenied
		}
		return nil
	}, nil
}
func (l *PolicyRuntimeLease) Close() error {
	if l == nil || l.state == nil {
		return nil
	}
	v := l.state
	v.once.Do(func() { v.owner.mu.Lock(); v.released = true; v.owner.policyActive--; v.owner.mu.Unlock() })
	return nil
}

func (a *LocalAuthority) negativeGuard() wgnative.MutationGuard {
	return func(ctx context.Context) error {
		if e := localAuthorityContext(ctx); e != nil {
			return e
		}
		if !a.usable() {
			return ErrInvalid
		}
		a.state.mu.Lock()
		defer a.state.mu.Unlock()
		if a.state.closed {
			return ErrClosed
		}
		return nil
	}
}
func (a *LocalAuthority) ObservationTime(ctx context.Context) (time.Time, error) {
	return a.ObserveClock(ctx)
}
