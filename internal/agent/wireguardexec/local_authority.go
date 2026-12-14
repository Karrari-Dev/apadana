package wireguardexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/safeclock"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const localAuthorityCurrentness = 5 * time.Second
const batchPermitLifetime = 60 * time.Second

type LocalAuthorityConfig struct {
	NodeID  string
	APIUID  uint32
	Journal *journal.Store
}
type LocalAuthority struct{ state *localAuthorityState }
type LocalSession struct{ state *localSessionState }
type localAuthorityState struct {
	mu                            sync.Mutex
	closed                        bool
	nodeID                        string
	apiUID                        uint32
	sampler                       string
	current                       *localSessionState
	nextEpoch                     uint64
	active, ensures, policyActive int
	journal                       *journal.Store
	clockGate                     chan struct{}
	clock                         *safeclock.Clock
	now                           func() (time.Time, error)
}
type localSessionState struct {
	owner            *localAuthorityState
	channel          *localipc.Channel
	check            func(context.Context) error
	id, subject      string
	epoch, sequence  uint64
	closed, poisoned bool
	currentUntil     time.Time
	fence            *localRevocation
}
type localRevocation struct{ _ byte }
type localPermitLease struct {
	once     sync.Once
	owner    *localAuthorityState
	session  *localSessionState
	fence    *localRevocation
	expires  time.Time
	ensure   bool
	batch    bool
	released bool
}

func (LocalAuthorityConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wireguardexec.LocalAuthorityConfig[redacted]")
}
func (LocalAuthorityConfig) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (LocalAuthority) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wireguardexec.LocalAuthority[redacted]")
}
func (LocalAuthority) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (LocalSession) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wireguardexec.LocalSession[redacted]")
}
func (LocalSession) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func localAuthorityContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}
func localAuthorityError(ctx context.Context, e error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return e
}
func localAuthorityUUID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrStorage
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	s := hex.EncodeToString(b[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], nil
}
func NewLocalAuthority(ctx context.Context, c LocalAuthorityConfig) (*LocalAuthority, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return nil, e
	}
	if !command.ValidID(c.NodeID) || c.APIUID == 0 || c.APIUID == ^uint32(0) || c.Journal == nil {
		return nil, ErrInvalid
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, ErrDenied
	}
	if c.Journal.BoundNodeID() != c.NodeID {
		return nil, ErrStorage
	}
	floor, e := c.Journal.ReadClockFloor(ctx)
	if e != nil {
		return nil, ErrStorage
	}
	clock, e := safeclock.New(ctx, floor)
	if e != nil {
		return nil, ErrDenied
	}
	sampler, e := localAuthorityUUID()
	if e != nil {
		return nil, e
	}
	a := &LocalAuthority{&localAuthorityState{nodeID: c.NodeID, apiUID: c.APIUID, sampler: sampler, journal: c.Journal, clockGate: make(chan struct{}, 1), clock: clock, now: clock.Now}}
	if _, e = a.ObserveClock(ctx); e != nil {
		return nil, e
	}
	return a, nil
}
func (a *LocalAuthority) usable() bool {
	return a != nil && a.state != nil && a.state.now != nil && a.state.journal != nil && a.state.clockGate != nil && command.ValidID(a.state.nodeID) && command.ValidID(a.state.sampler)
}
func (a *LocalAuthority) Clock(ctx context.Context) (time.Time, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return time.Time{}, e
	}
	if !a.usable() {
		return time.Time{}, ErrInvalid
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return time.Time{}, ErrClosed
	}
	now, e := s.now()
	if e != nil || now.IsZero() {
		return time.Time{}, ErrDenied
	}
	return now, nil
}

func (a *LocalAuthority) ObserveClock(ctx context.Context) (time.Time, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return time.Time{}, e
	}
	if !a.usable() {
		return time.Time{}, ErrInvalid
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	select {
	case a.state.clockGate <- struct{}{}:
		defer func() { <-a.state.clockGate }()
	case <-short.Done():
		return time.Time{}, short.Err()
	}
	now, e := a.Clock(short)
	if e != nil {
		return time.Time{}, e
	}
	floor := now.Unix()
	if now.Nanosecond() != 0 {
		floor++
	}
	got, e := a.state.journal.ObserveClockFloor(short, floor)
	if e != nil || got != floor {
		return time.Time{}, localAuthorityError(short, ErrStorage)
	}
	return now, nil
}
func (a *LocalAuthority) OpenSession(ctx context.Context, ch *localipc.Channel) (*LocalSession, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return nil, e
	}
	if !a.usable() || ch == nil {
		return nil, ErrInvalid
	}
	peer, e := ch.Peer(ctx)
	if e != nil || peer.UID() != a.state.apiUID || peer.PID() <= 0 || ch.Check(ctx) != nil {
		return nil, ErrDenied
	}
	id, e := localAuthorityUUID()
	if e != nil {
		return nil, e
	}
	subject, e := localAuthorityUUID()
	if e != nil {
		return nil, e
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if s.current != nil && !s.current.closed {
		return nil, ErrBusy
	}
	if s.nextEpoch == ^uint64(0) {
		return nil, ErrDenied
	}
	now, e := s.now()
	if e != nil {
		return nil, ErrDenied
	}
	s.nextEpoch++
	v := &localSessionState{owner: s, channel: ch, check: ch.Check, id: id, subject: subject, epoch: s.nextEpoch, currentUntil: now.Add(localAuthorityCurrentness), fence: &localRevocation{}}
	s.current = v
	return &LocalSession{v}, nil
}
func (s *LocalSession) valid() bool {
	return s != nil && s.state != nil && s.state.owner != nil && s.state.check != nil
}
func (s *LocalSession) ID() string {
	if !s.valid() {
		return ""
	}
	return s.state.id
}
func (s *LocalSession) Epoch() uint64 {
	if !s.valid() {
		return 0
	}
	return s.state.epoch
}
func (v *localSessionState) fenceLocked() { v.fence = &localRevocation{}; v.currentUntil = time.Time{} }
func (v *localSessionState) identityLocked(ctx context.Context) error {
	if v.owner.closed || v.closed || v.owner.current != v {
		return ErrClosed
	}
	if e := v.check(ctx); e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		v.closed = true
		v.fenceLocked()
		return localAuthorityError(ctx, ErrDenied)
	}
	return localAuthorityContext(ctx)
}
func (s *LocalSession) Caller(ctx context.Context) (VerifiedCaller, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return VerifiedCaller{}, e
	}
	if !s.valid() {
		return VerifiedCaller{}, ErrInvalid
	}
	v := s.state
	v.owner.mu.Lock()
	defer v.owner.mu.Unlock()
	if e := v.identityLocked(ctx); e != nil {
		return VerifiedCaller{}, e
	}
	return VerifiedCaller{nodeID: v.owner.nodeID, subjectID: v.subject, verified: true}, nil
}
func (s *LocalSession) Heartbeat(ctx context.Context, nonce string, seq, epoch uint64) error {
	if e := localAuthorityContext(ctx); e != nil {
		return e
	}
	if !s.valid() {
		return ErrInvalid
	}
	v := s.state
	v.owner.mu.Lock()
	defer v.owner.mu.Unlock()
	if e := v.identityLocked(ctx); e != nil {
		return e
	}
	if v.poisoned || nonce != v.id || seq == 0 || v.sequence == ^uint64(0) || seq != v.sequence+1 || epoch != v.epoch {
		v.poisoned = true
		v.fenceLocked()
		return ErrDenied
	}
	v.sequence = seq
	now, e := v.owner.now()
	if e != nil {
		v.fenceLocked()
		return ErrDenied
	}
	if !now.Before(v.currentUntil) {
		v.fence = &localRevocation{}
	}
	v.currentUntil = now.Add(localAuthorityCurrentness)
	return nil
}
func (a *LocalAuthority) SamplerCaller(ctx context.Context) (VerifiedCaller, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return VerifiedCaller{}, e
	}
	if !a.usable() {
		return VerifiedCaller{}, ErrInvalid
	}
	a.state.mu.Lock()
	defer a.state.mu.Unlock()
	if a.state.closed {
		return VerifiedCaller{}, ErrClosed
	}
	return VerifiedCaller{nodeID: a.state.nodeID, subjectID: a.state.sampler, verified: true}, nil
}
func (a *LocalAuthority) Acquire(ctx context.Context, c VerifiedCaller, in command.Command) (*Permit, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return nil, e
	}
	if !a.usable() || !c.verified || c.nodeID != a.state.nodeID || in.NodeID != a.state.nodeID {
		return nil, ErrDenied
	}
	d, e := wireguard.DecodePeerCommand(in)
	if e != nil {
		return nil, ErrInvalid
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.current
	if v == nil || c.subjectID != v.subject || c.subjectID == s.sampler || v.poisoned {
		return nil, ErrDenied
	}
	if e = v.identityLocked(ctx); e != nil {
		return nil, e
	}
	now, e := s.now()
	if e != nil || !now.Before(v.currentUntil) {
		v.fenceLocked()
		return nil, ErrDenied
	}
	ensure := in.Operation == "ensure"
	if !ensure && in.Operation != "remove" {
		return nil, ErrInvalid
	}
	if s.active >= 64 || ensure && s.ensures >= 48 {
		return nil, ErrBusy
	}
	s.active++
	if ensure {
		s.ensures++
	}
	until := now.Add(batchPermitLifetime)
	lease := &localPermitLease{owner: s, session: v, fence: v.fence, expires: until, ensure: ensure}
	return &Permit{nodeID: s.nodeID, digest: d.Digest, expires: until, check: lease.check, release: lease.release}, nil
}

func (a *LocalAuthority) AcquireBatch(ctx context.Context, c VerifiedCaller, items []command.Command) (*Permit, error) {
	if e := localAuthorityContext(ctx); e != nil {
		return nil, e
	}
	if !a.usable() || !c.verified || c.nodeID != a.state.nodeID || len(items) < 2 || len(items) > MaxRestoreBatch {
		return nil, ErrDenied
	}
	digests := make([][32]byte, 0, len(items))
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.current
	if v == nil || c.subjectID != v.subject || c.subjectID == s.sampler || v.poisoned {
		return nil, ErrDenied
	}
	if e := v.identityLocked(ctx); e != nil {
		return nil, e
	}
	now, e := s.now()
	if e != nil || !now.Before(v.currentUntil) {
		v.fenceLocked()
		return nil, ErrDenied
	}
	if s.active >= 64 || s.ensures >= 48 {
		return nil, ErrBusy
	}
	seen := map[string]bool{}
	for _, in := range items {
		if in.NodeID != a.state.nodeID || in.Operation != "ensure" || !command.ValidID(in.ID) || seen[in.ID] {
			return nil, ErrInvalid
		}
		seen[in.ID] = true
		d, decErr := wireguard.DecodePeerCommand(in)
		if decErr != nil || d.Envelope.NodeID != a.state.nodeID {
			return nil, ErrInvalid
		}
		digests = append(digests, d.Digest)
	}
	s.active++
	s.ensures++
	until := now.Add(batchPermitLifetime)
	lease := &localPermitLease{owner: s, session: v, fence: v.fence, expires: until, ensure: true, batch: true}
	return &Permit{nodeID: s.nodeID, digest: digests[0], digests: digests, expires: until, check: lease.check, release: lease.release}, nil
}
func (l *localPermitLease) check(ctx context.Context) error {
	if e := localAuthorityContext(ctx); e != nil {
		return e
	}
	s := l.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	v := l.session
	if l.released || s.closed || v.closed || v.poisoned || s.current != v || v.fence != l.fence {
		return ErrDenied
	}
	if e := v.identityLocked(ctx); e != nil {
		return e
	}
	now, e := s.now()
	if e != nil || !now.Before(l.expires) || (!l.batch && !now.Before(v.currentUntil)) {
		return ErrDenied
	}
	return nil
}
func (l *localPermitLease) release() {
	l.once.Do(func() {
		s := l.owner
		s.mu.Lock()
		defer s.mu.Unlock()
		if !l.released {
			l.released = true
			s.active--
			if l.ensure {
				s.ensures--
			}
		}
	})
}
func (s *LocalSession) Close() error {
	if !s.valid() {
		return nil
	}
	v := s.state
	v.owner.mu.Lock()
	v.closed = true
	v.fenceLocked()
	ch := v.channel
	v.owner.mu.Unlock()
	if ch != nil {
		return ch.Close()
	}
	return nil
}
func (a *LocalAuthority) Close() error {
	if !a.usable() {
		return nil
	}
	s := a.state
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	var ch *localipc.Channel
	if s.current != nil {
		s.current.closed = true
		s.current.fenceLocked()
		ch = s.current.channel
	}
	s.mu.Unlock()
	if ch != nil {
		return ch.Close()
	}
	return nil
}

func (a *LocalAuthority) BootSession(ctx context.Context) (VerifiedCaller, func(), error) {
	if e := localAuthorityContext(ctx); e != nil {
		return VerifiedCaller{}, nil, e
	}
	if !a.usable() {
		return VerifiedCaller{}, nil, ErrInvalid
	}
	subject, e := localAuthorityUUID()
	if e != nil {
		return VerifiedCaller{}, nil, e
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return VerifiedCaller{}, nil, ErrClosed
	}
	if s.current != nil && !s.current.closed {
		return VerifiedCaller{}, nil, ErrBusy
	}
	now, e := s.now()
	if e != nil {
		return VerifiedCaller{}, nil, ErrDenied
	}
	v := &localSessionState{owner: s, check: func(c context.Context) error { return c.Err() }, id: subject, subject: subject, currentUntil: now.Add(time.Minute), fence: &localRevocation{}}
	s.current = v
	done := func() {
		s.mu.Lock()
		v.closed = true
		v.fenceLocked()
		if s.current == v {
			s.current = nil
		}
		s.mu.Unlock()
	}
	return VerifiedCaller{nodeID: s.nodeID, subjectID: subject, verified: true}, done, nil
}
