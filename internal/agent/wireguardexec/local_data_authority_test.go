//go:build linux

package wireguardexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
)

type authenticatedDataFixture struct {
	*localAuthorityFixture
	dir string
}

func newAuthenticatedDataFixture(t *testing.T) *authenticatedDataFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: ROOT and different-UID channel required")
	}
	if !localAuthorityUIDDirectory(os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")) {
		t.Fatal("trusted synthetic executable directory required")
	}
	f := newLocalAuthorityFixture(t)
	_ = f.a.Close()
	_ = f.store.Close()
	dir := filepath.Join(t.TempDir(), "role-journal")
	var e error
	f.store, e = journal.Open(context.Background(), dir, node)
	if e != nil {
		t.Fatal("private journal")
	}
	out := &authenticatedDataFixture{f, dir}
	out.openAuthority(t)
	return out
}
func (f *authenticatedDataFixture) openAuthority(t *testing.T) {
	t.Helper()
	a, e := NewLocalAuthority(context.Background(), LocalAuthorityConfig{NodeID: node, APIUID: 65534, Journal: f.store})
	if e != nil {
		t.Fatal("concrete ROOT authority", e)
	}
	floor, e := f.store.ReadClockFloor(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	f.clockMu.Lock()
	if f.now.Before(time.Unix(floor, 0)) {
		f.now = time.Unix(floor, 0)
	}
	f.clockMu.Unlock()
	a.state.now = f.readClock
	f.a = a
	ch, _ := localAuthorityLinuxChannel(t)
	f.s, e = a.OpenSession(context.Background(), ch)
	if e != nil {
		t.Fatal("actual UID session")
	}
}
func (f *authenticatedDataFixture) lease(t *testing.T) *PolicyRuntimeLease {
	t.Helper()
	l, e := f.a.AcquirePolicyRuntime(context.Background())
	if e != nil {
		t.Fatal("operational policy lease", e)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}
func TestLocalPolicyAuthorityEOFDoesNotRevokeEstablishedData(t *testing.T) {
	f := newAuthenticatedDataFixture(t)
	ctx := context.Background()
	who := f.who(t)
	l := f.lease(t)
	if f.s.Close() != nil {
		t.Fatal("session close")
	}
	f.advance(6 * time.Second)
	if _, e := l.Clock(ctx); e != nil {
		t.Fatal("API EOF revoked ROOT data")
	}
	next := f.lease(t)
	if _, e := next.Clock(ctx); e != nil {
		t.Fatal("ROOT depended on API")
	}
	if p, e := f.a.Acquire(ctx, who, intent(t, 1, 1, 1, "ensure")); p != nil || e == nil {
		t.Fatal("EOF admitted mutation")
	}
}
func TestLocalPolicyAuthorityLeaseCapacityAndCopies(t *testing.T) {
	f := newAuthenticatedDataFixture(t)
	var leases []*PolicyRuntimeLease
	for i := 0; i < 16; i++ {
		leases = append(leases, f.lease(t))
	}
	if l, e := f.a.AcquirePolicyRuntime(context.Background()); l != nil || e != ErrBusy {
		t.Fatal("lease cap")
	}
	copy := *leases[0]
	_ = copy.Close()
	_ = leases[0].Close()
	if _, e := copy.Clock(context.Background()); e == nil {
		t.Fatal("released copy")
	}
	replacement := f.lease(t)
	for _, l := range leases {
		_ = l.Close()
	}
	_ = replacement.Close()
	if f.a.state.policyActive != 0 {
		t.Fatal("lease leak")
	}
}
func TestLocalPolicyAuthorityGuardAndClockFence(t *testing.T) {
	f := newAuthenticatedDataFixture(t)
	l := f.lease(t)
	for _, ttl := range []time.Duration{-1, 0, 5*time.Second + 1} {
		if g, e := l.GuardFor(ttl); g != nil || e != ErrInvalid {
			t.Fatal("TTL bound")
		}
	}
	g, e := l.GuardFor(5 * time.Second)
	if e != nil || g(context.Background()) != nil {
		t.Fatal("valid short lease")
	}
	f.advance(time.Second + time.Nanosecond)
	if g(context.Background()) == nil {
		t.Fatal("write budget extended lease")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = l.Clock(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation lost")
	}
}
func TestLocalPolicyAuthorityUnsafeClockAndClose(t *testing.T) {
	for _, mode := range []string{"clock", "close", "expired"} {
		t.Run(mode, func(t *testing.T) {
			f := newAuthenticatedDataFixture(t)
			l := f.lease(t)
			switch mode {
			case "clock":
				f.clockMu.Lock()
				f.clockErr = errors.New("private-clock")
				f.clockMu.Unlock()
			case "close":
				_ = f.a.Close()
			case "expired":
				f.advance(8 * time.Second)
			}
			if _, e := l.Clock(context.Background()); e == nil {
				t.Fatal("unsafe role retained lease")
			}
			if mode != "expired" {
				if next, e := f.a.AcquirePolicyRuntime(context.Background()); next != nil || e == nil {
					t.Fatal("unsafe role minted lease")
				}
			}
		})
	}
}
