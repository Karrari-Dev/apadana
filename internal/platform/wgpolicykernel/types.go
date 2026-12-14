package wgpolicykernel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

var (
	ErrInvalid     = errors.New("invalid wireguard kernel policy")
	ErrUnsupported = errors.New("unsupported wireguard kernel policy profile")
	ErrIdentity    = errors.New("wireguard kernel policy interface identity mismatch")
	ErrConflict    = errors.New("wireguard kernel policy ownership conflict")
	ErrStorage     = errors.New("wireguard kernel policy ownership unavailable")
	ErrGuardDenied = errors.New("wireguard kernel policy guard denied")
	ErrExpired     = errors.New("wireguard kernel policy lease expired")
	ErrNative      = errors.New("wireguard kernel policy command failed")
	ErrVerify      = errors.New("wireguard kernel policy result not verified")
	ErrTimeout     = errors.New("wireguard kernel policy command timed out")
	ErrOutputLimit = errors.New("wireguard kernel policy output limit exceeded")
	ErrClosed      = errors.New("wireguard kernel policy driver closed")
	ErrBusy        = errors.New("wireguard kernel policy driver busy")
)

const maxUnix int64 = 253402300799
const maxPeers = wireguard.MaxPeersPerInterface

type Config struct {
	NodeID, NamespaceID, InterfaceID string
	Native                           wgnative.Interface
	Pool                             netip.Prefix
	ServerAddress                    netip.Addr
	OwnershipDirectory               string
}
type Target struct {
	Policy            wgpolicy.Snapshot
	AddressIPv4       netip.Prefix
	FirstObservedUnix int64
}
type ClockSample struct {
	CeilingUnixSeconds int64
	BootTimeNanos      int64
}
type Observation struct {
	Ready, WatchdogLive          bool
	PreparedPeers, AdmittedPeers int
}

func (Config) String() string               { return "wgpolicykernel.Config[metadata]" }
func (c Config) GoString() string           { return c.String() }
func (c Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }
func (Target) String() string               { return "wgpolicykernel.Target[metadata]" }
func (t Target) GoString() string           { return t.String() }
func (t Target) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, t.String()) }

type names struct{ Table, IFB string }
type persistedTarget struct {
	Policy             []byte `json:"policy"`
	Address            string `json:"address"`
	First              int64  `json:"first"`
	Prepared, Admitted bool
	Removing           bool
	Previous           *persistedTarget `json:"previous,omitempty"`
	firstPending       bool
}
type marker struct {
	Version           int `json:"version"`
	ConfigHash, Owner string
	IFBIndex          int
	Ready             bool
}
type execRequest struct {
	tool     string
	args     []string
	input    []byte
	mutation bool
	prepare  func() ([]byte, error)
}
type runFunc func(context.Context, execRequest, wgnative.MutationGuard) ([]byte, error)
type Driver struct {
	mu             sync.Mutex
	watchMu        sync.Mutex
	ready          atomic.Bool
	closedFlag     atomic.Bool
	ifbIndex       atomic.Int64
	shapingDirty   atomic.Bool
	shapingChecked atomic.Int64
	admissible     atomic.Pointer[map[netip.Addr]bool]
	cfg            Config
	names          names
	ctx            context.Context
	cancel         context.CancelFunc
	closed         bool
	marker         marker
	basePresent    bool
	targets        map[uint16]persistedTarget
	run            runFunc
	classRead      func(context.Context, string) ([]map[string]any, error)
	tableComment   func(context.Context, string, string, uint64) (string, error)
	identity       func(context.Context) error
	boot           func() (int64, error)
	saveBase       func(marker) error
	saveTarget     func(uint16, persistedTarget) error
	saveFast       func(uint16, persistedTarget) error
	flushDir       func() error
	deleteTarget   func(uint16) error
	release        func() error
}

func derive(c Config) names {
	s := sha256.Sum256([]byte(c.NodeID + "/" + c.NamespaceID + "/" + c.InterfaceID))
	return names{Table: fmt.Sprintf("apd_%x", s[:8]), IFB: fmt.Sprintf("apdi%x", s[:5])}
}
func validateConfig(c Config) error {
	if !command.ValidID(c.NodeID) || !command.ValidID(c.NamespaceID) || !command.ValidID(c.InterfaceID) || c.Native.Index < 1 || c.Native.Index > 2147483647 || c.Native.PublicKey == ([32]byte{}) || len(c.Native.Name) < 1 || len(c.Native.Name) > 15 || c.OwnershipDirectory == "" || !c.Pool.IsValid() || !c.Pool.Addr().Is4() || c.Pool != c.Pool.Masked() || c.Pool.Bits() < 16 || c.Pool.Bits() > 30 {
		return ErrInvalid
	}
	for _, r := range c.Native.Name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return ErrInvalid
		}
	}
	if c.Native.Name[0] == '-' || c.Native.Name == "." || c.Native.Name == ".." || c.Native.Name == "all" || c.Native.Name == "interfaces" {
		return ErrInvalid
	}
	dummy := c.Pool.Addr().Next()
	if dummy == c.ServerAddress {
		dummy = dummy.Next()
	}
	if wireguard.ValidatePlacement(wireguard.PeerSpec{AddressIPv4: netip.PrefixFrom(dummy, 32)}, c.Pool, c.ServerAddress) != nil {
		return ErrInvalid
	}
	return nil
}
func (d *Driver) target(t Target) (uint16, error) {
	if d == nil || !t.Policy.Valid() {
		return 0, ErrInvalid
	}
	s := t.Policy.Spec()
	if s.NodeID != d.cfg.NodeID || s.Generation < 1 || wireguard.ValidatePlacement(wireguard.PeerSpec{AddressIPv4: t.AddressIPv4}, d.cfg.Pool, d.cfg.ServerAddress) != nil {
		return 0, ErrInvalid
	}
	if _, e := t.Policy.EffectiveDeadline(t.FirstObservedUnix); e != nil {
		return 0, ErrInvalid
	}
	a, b := t.AddressIPv4.Addr().As4(), d.cfg.Pool.Addr().As4()
	offset := binary.BigEndian.Uint32(a[:]) - binary.BigEndian.Uint32(b[:])
	if offset < 1 || offset >= 65535 {
		return 0, ErrInvalid
	}
	return uint16(offset), nil
}

func (d *Driver) publishTargets() error {
	owned := make(map[netip.Addr]bool, len(d.targets))
	for _, record := range d.targets {
		if !record.Prepared {
			continue
		}
		target, e := decodeRecord(record)
		if e != nil {
			return e
		}
		addr := target.AddressIPv4.Addr()
		if owned[addr] {
			return ErrConflict
		}
		owned[addr] = true
	}
	d.admissible.Store(&owned)
	return nil
}
func (d *Driver) checkPublishedAdmissions(state nftState) error {
	owned := d.admissible.Load()
	if owned == nil {
		return ErrVerify
	}
	for addr := range state.admitted {
		if !(*owned)[addr] {
			return ErrConflict
		}
	}
	return nil
}
func minor(v uint16) string { return strconv.FormatUint(uint64(v), 16) }
func targetRecord(t Target) persistedTarget {
	return persistedTarget{Policy: t.Policy.Canonical(), Address: t.AddressIPv4.String(), First: t.FirstObservedUnix}
}

var decoded struct {
	sync.Mutex
	policies map[string]wgpolicy.Snapshot
}

func decodeRecord(r persistedTarget) (Target, error) {
	a, ae := netip.ParsePrefix(r.Address)
	if ae != nil {
		return Target{}, ErrStorage
	}
	key := string(r.Policy)
	decoded.Lock()
	p, ok := decoded.policies[key]
	decoded.Unlock()
	if !ok {
		var e error
		if p, e = wgpolicy.Decode(r.Policy); e != nil {
			return Target{}, ErrStorage
		}
		decoded.Lock()
		if decoded.policies == nil || len(decoded.policies) >= 4*maxPeers {
			decoded.policies = make(map[string]wgpolicy.Snapshot, maxPeers)
		}
		decoded.policies[key] = p
		decoded.Unlock()
	}
	return Target{p, a, r.First}, nil
}
func sameTarget(a persistedTarget, b Target) bool {
	t, e := decodeRecord(a)
	return e == nil && t.Policy.Digest() == b.Policy.Digest() && t.AddressIPv4 == b.AddressIPv4 && t.FirstObservedUnix == b.FirstObservedUnix
}
func (d *Driver) enter(ctx context.Context, guard wgnative.MutationGuard, write bool) (func(), error) {
	if d == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if write && guard == nil {
		return nil, ErrGuardDenied
	}
	if d.run == nil || d.identity == nil || d.boot == nil || d.saveBase == nil || d.saveTarget == nil || d.deleteTarget == nil {
		return nil, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if !d.lockWithin(ctx, 2*time.Second) {
		return nil, ErrBusy
	}
	if d.closed || d.closedFlag.Load() {
		d.mu.Unlock()
		return nil, ErrClosed
	}
	if e := ctx.Err(); e != nil {
		d.mu.Unlock()
		return nil, e
	}
	return d.mu.Unlock, nil
}
func (d *Driver) lockWithin(ctx context.Context, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for !d.mu.TryLock() {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

func (d *Driver) Close() error {
	if d == nil {
		return nil
	}
	d.closedFlag.Store(true)
	d.ready.Store(false)
	if d.cancel != nil {
		d.cancel()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.watchMu.Lock()
	defer d.watchMu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	if d.release != nil {
		return d.release()
	}
	return nil
}
func (d *Driver) read(ctx context.Context, tool string, args ...string) ([]byte, error) {
	if e := d.identity(ctx); e != nil {
		return nil, e
	}
	raw, e := d.run(ctx, execRequest{tool: tool, args: args}, nil)
	if e != nil {
		return nil, e
	}
	if e = d.identity(ctx); e != nil {
		return nil, e
	}
	return raw, nil
}
func (d *Driver) effect(ctx context.Context, r execRequest, g wgnative.MutationGuard) error {
	if g == nil {
		return ErrGuardDenied
	}
	if e := d.identity(ctx); e != nil {
		return e
	}
	r.mutation = true
	if r.tool == "tc" {
		d.shapingDirty.Store(true)
	}
	if _, e := d.run(ctx, r, g); e != nil {
		d.shapingDirty.Store(true)
		return e
	}
	return d.identity(ctx)
}
func remaining(stamp ClockSample, until int64, boot int64, capMS int64) (int64, error) {
	if stamp.CeilingUnixSeconds < 1 || stamp.CeilingUnixSeconds > maxUnix || stamp.BootTimeNanos < 0 || boot < stamp.BootTimeNanos || boot-stamp.BootTimeNanos > int64(5*time.Second) || until < 1 || until > maxUnix {
		return 0, ErrExpired
	}
	elapsed := (boot - stamp.BootTimeNanos + int64(time.Millisecond) - 1) / int64(time.Millisecond)
	ms := (until-stamp.CeilingUnixSeconds)*1000 - elapsed
	if ms <= 0 {
		return 0, ErrExpired
	}
	if capMS > 0 && ms > capMS {
		ms = capMS
	}
	return ms, nil
}
