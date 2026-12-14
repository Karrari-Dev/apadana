package wireguardexec

import (
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/protocols/wireguard"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type localAuthorityFixture struct {
	a             *LocalAuthority
	s             *LocalSession
	store         *journal.Store
	clockMu       sync.Mutex
	now           time.Time
	clockErr      error
	channelClosed atomic.Bool
}

func newLocalAuthorityFixture(t *testing.T) *localAuthorityFixture {
	t.Helper()
	f := &localAuthorityFixture{now: time.Now().UTC().Truncate(time.Second)}
	dir := filepath.Join(t.TempDir(), "journal")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	var e error
	f.store, e = journal.Open(context.Background(), dir, node)
	if e != nil {
		t.Fatal("private real journal", e)
	}
	sampler, e := localAuthorityUUID()
	if e != nil {
		t.Fatal(e)
	}
	f.a = &LocalAuthority{&localAuthorityState{nodeID: node, apiUID: 12345, sampler: sampler, journal: f.store, clockGate: make(chan struct{}, 1), now: f.readClock}}
	f.s = f.attach(t)
	t.Cleanup(func() { _ = f.a.Close(); _ = f.store.Close() })
	return f
}
func (f *localAuthorityFixture) readClock() (time.Time, error) {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	return f.now, f.clockErr
}
func (f *localAuthorityFixture) advance(d time.Duration) {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	f.now = f.now.Add(d)
}
func (f *localAuthorityFixture) attach(t *testing.T) *LocalSession {
	t.Helper()
	id, e := localAuthorityUUID()
	if e != nil {
		t.Fatal(e)
	}
	subject, e := localAuthorityUUID()
	if e != nil {
		t.Fatal(e)
	}
	f.a.state.mu.Lock()
	defer f.a.state.mu.Unlock()
	f.a.state.nextEpoch++
	v := &localSessionState{owner: f.a.state, id: id, subject: subject, epoch: f.a.state.nextEpoch, currentUntil: f.now.Add(localAuthorityCurrentness), fence: &localRevocation{}, check: func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f.channelClosed.Load() {
			return errors.New("private channel detail")
		}
		return nil
	}}
	f.a.state.current = v
	return &LocalSession{v}
}
func (f *localAuthorityFixture) who(t *testing.T) VerifiedCaller {
	t.Helper()
	c, e := f.s.Caller(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func (f *localAuthorityFixture) permit(t *testing.T, op string) *Permit {
	t.Helper()
	p, e := f.a.Acquire(context.Background(), f.who(t), intent(t, 1, 1, 1, op))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(p.close)
	return p
}
func localAuthorityCheckPermit(t *testing.T, p *Permit, op string, want bool) {
	t.Helper()
	d, e := wireguard.DecodePeerCommand(intent(t, 1, 1, 1, op))
	if e != nil {
		t.Fatal(e)
	}
	if (p.valid(context.Background(), node, d.Digest) == nil) != want {
		t.Fatal("command-bound permit validity mismatch")
	}
}
func TestLocalAuthorityZeroAndCancelled(t *testing.T) {
	ctx := context.Background()
	for name, a := range map[string]*LocalAuthority{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			if s, e := a.OpenSession(ctx, nil); s != nil || e == nil {
				t.Fatal("zero session")
			}
			if c, e := a.SamplerCaller(ctx); c.verified || e == nil {
				t.Fatal("zero sampler")
			}
			if p, e := a.Acquire(ctx, VerifiedCaller{}, intent(t, 1, 1, 1, "ensure")); p != nil || e == nil {
				t.Fatal("zero permit")
			}
			if a.Close() != nil {
				t.Fatal("zero close")
			}
		})
	}
	for name, s := range map[string]*LocalSession{"nil": nil, "zero": {}} {
		t.Run("session-"+name, func(t *testing.T) {
			if s.ID() != "" || s.Epoch() != 0 {
				t.Fatal("zero identity")
			}
			if _, e := s.Caller(ctx); e == nil {
				t.Fatal("zero caller")
			}
			if s.Heartbeat(ctx, "", 1, 1) == nil {
				t.Fatal("zero control")
			}
			_ = s.Close()
		})
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if a, e := NewLocalAuthority(canceled, LocalAuthorityConfig{}); a != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation")
	}
	if a, e := NewLocalAuthority(nil, LocalAuthorityConfig{}); a != nil || e != ErrInvalid {
		t.Fatal("nil context")
	}
}
func TestLocalAuthorityFormattingRedacts(t *testing.T) {
	for _, v := range []any{LocalAuthority{}, LocalSession{}, LocalAuthorityConfig{NodeID: "PRIVATE"}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			if s := fmt.Sprintf(verb, v); len(s) == 0 || containsPrivate(s) {
				t.Fatal("formatter")
			}
		}
		b, e := json.Marshal(v)
		if e != nil || string(b) != `"[redacted]"` {
			t.Fatal("json")
		}
	}
}
func containsPrivate(v string) bool {
	for i := 0; i+7 <= len(v); i++ {
		if v[i:i+7] == "PRIVATE" {
			return true
		}
	}
	return false
}
func TestLocalAuthorityOperationalSessionAndDigest(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	ctx := context.Background()
	p := f.permit(t, "ensure")
	localAuthorityCheckPermit(t, p, "ensure", true)
	localAuthorityCheckPermit(t, p, "remove", false)
	sampler, e := f.a.SamplerCaller(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for name, c := range map[string]VerifiedCaller{"zero": {}, "sampler": sampler, "foreign": {verified: true, nodeID: node, subjectID: "foreign"}} {
		t.Run(name, func(t *testing.T) {
			if p, e := f.a.Acquire(ctx, c, intent(t, 1, 1, 1, "ensure")); p != nil || e == nil {
				t.Fatal("unscoped caller admitted")
			}
		})
	}
	if e = f.s.Heartbeat(ctx, f.s.ID(), 1, f.s.Epoch()); e != nil {
		t.Fatal(e)
	}
	localAuthorityCheckPermit(t, p, "ensure", true)
	if e = f.s.Heartbeat(ctx, f.s.ID(), 2, f.s.Epoch()+1); e != ErrDenied {
		t.Fatal(e)
	}
	localAuthorityCheckPermit(t, p, "ensure", false)
	if f.s.Heartbeat(ctx, f.s.ID(), 3, f.s.Epoch()) == nil {
		t.Fatal("invalidated session reopened")
	}
}
func TestLocalAuthorityMalformedControlPoisons(t *testing.T) {
	for _, mode := range []string{"nonce", "sequence", "epoch", "zero"} {
		t.Run(mode, func(t *testing.T) {
			f := newLocalAuthorityFixture(t)
			p := f.permit(t, "ensure")
			nonce, seq, epoch := f.s.ID(), uint64(1), f.s.Epoch()
			switch mode {
			case "nonce":
				nonce = "foreign"
			case "sequence":
				seq = 2
			case "epoch":
				epoch++
			case "zero":
				seq = 0
			}
			if f.s.Heartbeat(context.Background(), nonce, seq, epoch) == nil {
				t.Fatal("bad control admitted")
			}
			localAuthorityCheckPermit(t, p, "ensure", false)
			if f.s.Heartbeat(context.Background(), f.s.ID(), 1, f.s.Epoch()) == nil {
				t.Fatal("poisoned reopened")
			}
		})
	}
}
func TestLocalAuthorityCurrentnessCloseAndReconnect(t *testing.T) {
	for _, mode := range []string{"expired", "channel", "close", "reconnect", "clock"} {
		t.Run(mode, func(t *testing.T) {
			f := newLocalAuthorityFixture(t)
			old := f.who(t)
			p := f.permit(t, "ensure")
			switch mode {
			case "expired":
				f.advance(5 * time.Second)
			case "channel":
				f.channelClosed.Store(true)
			case "close":
				_ = f.a.Close()
			case "reconnect":
				_ = f.s.Close()
				f.s = f.attach(t)
			case "clock":
				f.clockMu.Lock()
				f.clockErr = errors.New("PRIVATE")
				f.clockMu.Unlock()
			}
			localAuthorityCheckPermit(t, p, "ensure", false)
			if q, e := f.a.Acquire(context.Background(), old, intent(t, 1, 1, 1, "ensure")); q != nil || e == nil {
				t.Fatal("stale caller admitted")
			}
		})
	}
}
func TestLocalAuthorityPermitCapacityReleaseOnce(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	ctx := context.Background()
	var ps []*Permit
	for i := 0; i < 48; i++ {
		ps = append(ps, f.permit(t, "ensure"))
	}
	if p, e := f.a.Acquire(ctx, f.who(t), intent(t, 1, 1, 1, "ensure")); p != nil || e != ErrBusy {
		t.Fatal("ensure cap")
	}
	for i := 0; i < 16; i++ {
		ps = append(ps, f.permit(t, "remove"))
	}
	if p, e := f.a.Acquire(ctx, f.who(t), intent(t, 1, 1, 1, "remove")); p != nil || e != ErrBusy {
		t.Fatal("total cap")
	}
	ps[0].close()
	ps[0].close()
	if f.a.state.active != 63 || f.a.state.ensures != 47 {
		t.Fatal("release copy")
	}
	localAuthorityCheckPermit(t, ps[0], "ensure", false)
	replacement := f.permit(t, "ensure")
	replacement.close()
	for _, p := range ps {
		p.close()
	}
	if f.a.state.active != 0 || f.a.state.ensures != 0 {
		t.Fatal("leaked permits")
	}
}
func TestLocalAuthorityCancelledControlDoesNotConsumeSequence(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(f.s.Heartbeat(ctx, f.s.ID(), 1, f.s.Epoch()), context.Canceled) || f.s.state.sequence != 0 {
		t.Fatal("canceled control consumed sequence")
	}
	if f.s.Heartbeat(context.Background(), f.s.ID(), 1, f.s.Epoch()) != nil {
		t.Fatal("valid sequence lost")
	}
}

func TestLocalAuthorityOldPermitNeverExtendedByHeartbeat(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	p := f.permit(t, "ensure")
	f.advance(5 * time.Second)
	if f.s.Heartbeat(context.Background(), f.s.ID(), 1, f.s.Epoch()) != nil {
		t.Fatal("valid heartbeat could not restore currentness")
	}
	localAuthorityCheckPermit(t, p, "ensure", false)
	fresh := f.permit(t, "ensure")
	localAuthorityCheckPermit(t, fresh, "ensure", true)
}

func TestLocalAuthorityConcurrentClockObservationsRemainOrdered(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	f.a.state.now = func() (time.Time, error) {
		f.clockMu.Lock()
		defer f.clockMu.Unlock()
		f.now = f.now.Add(time.Second)
		return f.now, nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := f.a.ObserveClock(context.Background()); errs <- e }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("ordered clock observation rejected", e)
		}
	}
	now, _ := f.readClock()
	floor, e := f.store.ReadClockFloor(context.Background())
	if e != nil || floor != now.Unix() {
		t.Fatal("observation high-water mismatch")
	}
}
func TestLocalAuthorityClockObservationGateIsBoundedAndIndependent(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	f.a.state.clockGate <- struct{}{}
	defer func() { <-f.a.state.clockGate }()
	p := f.permit(t, "ensure")
	localAuthorityCheckPermit(t, p, "ensure", true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, e := f.a.ObserveClock(ctx); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("clock observation waited without context bound")
	}
	localAuthorityCheckPermit(t, p, "ensure", true)
}

func TestBatchPermitOutlivesSessionCurrentness(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	first := intent(t, 11, 1, 1, "ensure")
	second := intent(t, 12, 1, 1, "ensure")
	p, err := f.a.AcquireBatch(context.Background(), f.who(t), []command.Command{first, second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	decoded, err := wireguard.DecodePeerCommand(first)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(localAuthorityCurrentness)
	if p.valid(context.Background(), node, decoded.Digest) != nil {
		t.Fatal("batch permit died with the session window")
	}
	f.advance(batchPermitLifetime)
	if p.valid(context.Background(), node, decoded.Digest) == nil {
		t.Fatal("batch permit outlived its budget")
	}
}

func TestLocalAuthorityPermitLivesWhileTheSessionStaysCurrent(t *testing.T) {
	f := newLocalAuthorityFixture(t)
	p := f.permit(t, "ensure")
	for seq := uint64(1); seq <= 4; seq++ {
		f.advance(4 * time.Second)
		if f.s.Heartbeat(context.Background(), f.s.ID(), seq, f.s.Epoch()) != nil {
			t.Fatal("heartbeat refused")
		}
	}
	localAuthorityCheckPermit(t, p, "ensure", true)
	f.advance(6 * time.Second)
	localAuthorityCheckPermit(t, p, "ensure", false)
	if f.s.Heartbeat(context.Background(), f.s.ID(), 5, f.s.Epoch()) != nil {
		t.Fatal("heartbeat after a gap refused")
	}
	localAuthorityCheckPermit(t, p, "ensure", false)
}
