package wireguardexec

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/platform/wgpolicykernel"
	"apadana.local/apadana/internal/protocols/wireguard"
)

type PolicyInterface struct {
	Interface OwnedInterface
	Directory string
}

type policyFresh struct{ observed time.Time }
type policyInterface struct {
	owned  OwnedInterface
	kernel *wgpolicykernel.Driver
	fresh  atomic.Pointer[policyFresh]
}
type policyRuntime struct {
	authority      *LocalAuthority
	journal        *journal.Store
	interfaces     map[string]*policyInterface
	connectionSeat func([32]byte) bool
}

func (e *Executor) SetConnectionSeatCheck(check func([32]byte) bool) {
	if e != nil && e.policy != nil {
		e.policy.connectionSeat = check
	}
}

func (p *policyRuntime) connectionSeatAllows(spec wgpolicy.Spec, key [32]byte) bool {
	if spec.ConnectionMode != "strict" || spec.MaxConnections == nil {
		return true
	}
	return p.connectionSeat != nil && p.connectionSeat(key)
}

const policyWatchdogTTL = 3 * time.Second

func (p *policyRuntime) verifyNext() {
	if p == nil {
		return
	}
	for _, i := range p.interfaces {
		i.kernel.VerifyNext()
	}
}

const policyObservationBudget = 15 * time.Second

func NewManaged(ctx context.Context, nodeID string, store *journal.Store, resolver Resolver, native Native, authority *LocalAuthority, secrets Secrets, configured []PolicyInterface) (*Executor, error) {
	if ctx == nil || authority == nil || !authority.usable() || authority.state.nodeID != nodeID || len(configured) < 1 || len(configured) > 64 {
		return nil, ErrInvalid
	}
	e, err := New(nodeID, store, resolver, native, authority, secrets)
	if err != nil {
		return nil, err
	}
	p := &policyRuntime{authority: authority, journal: store, interfaces: make(map[string]*policyInterface, len(configured))}
	fail := func(err error) (*Executor, error) { _ = p.close(); _ = e.Close(); return nil, err }
	dirs := make(map[string]bool, len(configured))
	for _, cfg := range configured {
		i := cfg.Interface
		if !command.ValidID(i.ID) || dirs[cfg.Directory] || p.interfaces[i.ID] != nil {
			return fail(ErrInvalid)
		}
		actual, er := resolver.Resolve(ctx, nodeID, i.ID)
		if er != nil || identity(nodeID, actual) != identity(nodeID, i) || actual.Native != i.Native {
			return fail(ErrInvalid)
		}
		d, er := wgpolicykernel.New(ctx, wgpolicykernel.Config{NodeID: nodeID, NamespaceID: i.NamespaceID, InterfaceID: i.ID, Native: i.Native, Pool: i.Pool, ServerAddress: i.ServerAddress, OwnershipDirectory: cfg.Directory})
		if er != nil {
			return fail(ErrNative)
		}
		entry := &policyInterface{owned: i, kernel: d}
		p.interfaces[i.ID] = entry
		dirs[cfg.Directory] = true

		if er = d.EnsureInterface(ctx, authority.negativeGuard()); er != nil {
			return fail(ErrNative)
		}
	}
	e.policy = p
	return e, nil
}

func (p *policyRuntime) close() error {
	var result error
	for _, i := range p.interfaces {
		i.fresh.Store(nil)
		if i.kernel.Close() != nil {
			result = ErrNative
		}
	}
	return result
}

func (p *policyRuntime) entry(iface OwnedInterface) (*policyInterface, error) {
	if p == nil {
		return nil, ErrPolicyUnsupported
	}
	i := p.interfaces[iface.ID]
	if i == nil || identity(p.authority.state.nodeID, i.owned) != identity(p.authority.state.nodeID, iface) || i.owned.Native != iface.Native {
		return nil, ErrInvalid
	}
	return i, nil
}

func permitGuard(permit *Permit, node string, digest [32]byte) wgnative.MutationGuard {
	return func(ctx context.Context) error { return permit.valid(ctx, node, digest) }
}

func (p *policyRuntime) prepare(ctx context.Context, iface OwnedInterface, d wireguard.DecodedCommand, binding journal.CounterBinding, permit *Permit) error {
	i, err := p.entry(iface)
	if err != nil {
		return err
	}
	if !d.Policy.Valid() {
		return ErrPolicyUnsupported
	}
	state, err := p.journal.RegisterPolicy(ctx, d.Envelope, identity(d.Envelope.NodeID, iface), binding, d.Policy)
	if err != nil {
		return samplingStorageError(err)
	}
	target := wgpolicykernel.Target{Policy: state.Snapshot, AddressIPv4: d.Peer.AddressIPv4, FirstObservedUnix: state.FirstObservedUnix}
	_, err = i.kernel.EnsurePolicy(ctx, target, permitGuard(permit, d.Envelope.NodeID, d.Digest))
	if err != nil {
		return policyError(err)
	}
	return nil
}

func (p *policyRuntime) prepareMany(ctx context.Context, iface OwnedInterface, rows []freshRow, permit *Permit) error {
	i, err := p.entry(iface)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	started := time.Now()
	targets := make([]wgpolicykernel.Target, 0, len(rows))
	for n := range rows {
		row := rows[n]
		if !row.decoded.Policy.Valid() {
			return ErrPolicyUnsupported
		}
		state, regErr := p.journal.RegisterPolicy(ctx, row.decoded.Envelope, identity(row.decoded.Envelope.NodeID, iface), row.binding, row.decoded.Policy)
		if regErr != nil {
			return samplingStorageError(regErr)
		}
		targets = append(targets, wgpolicykernel.Target{Policy: state.Snapshot, AddressIPv4: row.decoded.Peer.AddressIPv4, FirstObservedUnix: state.FirstObservedUnix})
	}
	registered := time.Now()
	err = policyError(i.kernel.PrepareTargets(ctx, targets, permitGuard(permit, rows[0].decoded.Envelope.NodeID, rows[0].decoded.Digest)))
	log.Printf("wireguard policy prepare peers=%d register=%s kernel=%s", len(targets), registered.Sub(started).Round(time.Millisecond), time.Since(registered).Round(time.Millisecond))
	return err
}

func (p *policyRuntime) admitMany(ctx context.Context, iface OwnedInterface, rows []freshRow, permit *Permit) error {
	i, err := p.entry(iface)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	targets := make([]wgpolicykernel.Target, 0, len(rows))
	commandGuard := permitGuard(permit, rows[0].decoded.Envelope.NodeID, rows[0].decoded.Digest)
	for n := range rows {
		row := rows[n]
		state, readErr := p.journal.ReadPolicy(ctx, row.decoded.Envelope.ResourceID, row.decoded.Envelope.Generation)
		if readErr != nil || state.Snapshot.Digest() != row.decoded.Policy.Digest() {
			return ErrStorage
		}
		spec := state.Snapshot.Spec()
		usage, usageErr := p.journal.ReadPeriodUsage(ctx, spec.UserID, spec.MeterEpoch)
		if usageErr != nil {
			return samplingStorageError(usageErr)
		}
		quota, quotaErr := state.Snapshot.QuotaReached(usage.UploadBytes, usage.DownloadBytes)
		if quotaErr != nil {
			return ErrInvalid
		}
		if quota {
			return ErrPolicyUnsupported
		}
		target := wgpolicykernel.Target{Policy: state.Snapshot, AddressIPv4: row.decoded.Peer.AddressIPv4, FirstObservedUnix: state.FirstObservedUnix}
		if !p.connectionSeatAllows(spec, row.decoded.Peer.PublicKey) {
			if err := i.kernel.Block(ctx, target, commandGuard); err != nil {
				return policyError(err)
			}
			continue
		}
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil
	}
	lease, err := p.authority.AcquirePolicyRuntime(ctx)
	if err != nil {
		return ErrDenied
	}
	defer lease.Close()
	now, err := lease.Clock(ctx)
	if err != nil {
		return ErrDenied
	}
	clock, err := wgpolicykernel.CaptureClock(now)
	if err != nil {
		return ErrDenied
	}
	dataGuard, err := lease.GuardFor(policyWatchdogTTL)
	if err != nil {
		return ErrDenied
	}
	guard := wgnative.MutationGuard(func(ctx context.Context) error {
		if err := commandGuard(ctx); err != nil {
			return err
		}
		return dataGuard(ctx)
	})
	return policyError(i.kernel.AdmitTargets(ctx, targets, clock, guard))
}

func (p *policyRuntime) admit(ctx context.Context, iface OwnedInterface, d wireguard.DecodedCommand, permit *Permit) error {
	i, err := p.entry(iface)
	if err != nil {
		return err
	}
	state, err := p.journal.ReadPolicy(ctx, d.Envelope.ResourceID, d.Envelope.Generation)
	if err != nil || state.Snapshot.Digest() != d.Policy.Digest() {
		return ErrStorage
	}
	spec := state.Snapshot.Spec()
	usage, err := p.journal.ReadPeriodUsage(ctx, spec.UserID, spec.MeterEpoch)
	if err != nil {
		return samplingStorageError(err)
	}
	quota, err := state.Snapshot.QuotaReached(usage.UploadBytes, usage.DownloadBytes)
	if err != nil {
		return ErrInvalid
	}
	target := wgpolicykernel.Target{Policy: state.Snapshot, AddressIPv4: d.Peer.AddressIPv4, FirstObservedUnix: state.FirstObservedUnix}
	lease, err := p.authority.AcquirePolicyRuntime(ctx)
	if err != nil {
		return ErrDenied
	}
	defer lease.Close()
	now, err := lease.Clock(ctx)
	if err != nil {
		return ErrDenied
	}
	commandGuard := permitGuard(permit, d.Envelope.NodeID, d.Digest)
	if quota || !p.connectionSeatAllows(spec, d.Peer.PublicKey) || state.EffectiveDeadlineUnix != 0 && !now.Before(time.Unix(state.EffectiveDeadlineUnix, 0)) {
		return policyError(i.kernel.Block(ctx, target, commandGuard))
	}
	clock, err := wgpolicykernel.CaptureClock(now)
	if err != nil {
		return ErrDenied
	}
	dataGuard, err := lease.GuardFor(policyWatchdogTTL)
	if err != nil {
		return ErrDenied
	}
	guard := wgnative.MutationGuard(func(ctx context.Context) error {
		if err := commandGuard(ctx); err != nil {
			return err
		}
		return dataGuard(ctx)
	})
	return policyError(i.kernel.Admit(ctx, target, clock, guard))
}

func (p *policyRuntime) quiesce(ctx context.Context, iface OwnedInterface, d wireguard.DecodedCommand, permit *Permit, remove bool) error {
	i, err := p.entry(iface)
	if err != nil {
		return err
	}
	state, err := p.journal.ReadPolicy(ctx, d.Envelope.ResourceID, d.Envelope.Generation)
	if errors.Is(err, journal.ErrPolicyMissing) && d.Envelope.Operation == "remove" {
		return nil
	}
	if err != nil {
		return samplingStorageError(err)
	}
	target := wgpolicykernel.Target{Policy: state.Snapshot, AddressIPv4: d.Peer.AddressIPv4, FirstObservedUnix: state.FirstObservedUnix}
	g := permitGuard(permit, d.Envelope.NodeID, d.Digest)
	if remove {
		return policyError(i.kernel.RemovePolicy(ctx, target, g))
	}
	return policyError(i.kernel.Block(ctx, target, g))
}

func policyError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, wgpolicykernel.ErrBusy) {
		return ErrBusy
	}
	if errors.Is(err, wgpolicykernel.ErrGuardDenied) || errors.Is(err, wgpolicykernel.ErrExpired) {
		return ErrDenied
	}
	return ErrNative
}

func (p *policyRuntime) reconcile(ctx context.Context, iface OwnedInterface, observed time.Time) (err error) {
	i, err := p.entry(iface)
	if err != nil {
		return err
	}
	defer func() {
		if !keepsObservation(err) {
			i.fresh.Store(nil)
		}
	}()
	rows, err := p.journal.PolicyTargets(ctx, iface.ID)
	if errors.Is(err, journal.ErrPolicyPending) {
		return ErrBusy
	}
	if err != nil {
		return samplingStorageError(err)
	}
	lease, err := p.authority.AcquirePolicyRuntime(ctx)
	if err != nil {

		closeErr := i.kernel.BlockInterface(ctx, p.authority.negativeGuard())
		if closeErr != nil && !errors.Is(closeErr, wgpolicykernel.ErrGuardDenied) {
			return policyError(closeErr)
		}
		return nil
	}
	defer lease.Close()
	now, err := lease.Clock(ctx)
	if err != nil {
		return ErrDenied
	}
	clock, err := wgpolicykernel.CaptureClock(now)
	if err != nil {
		return ErrDenied
	}
	targets := make([]wgpolicykernel.Target, len(rows))
	allowed := make([]bool, len(rows))
	for n, row := range rows {
		if row.InterfaceIdentity != identity(row.Binding.NodeID, iface) {
			return ErrStorage
		}
		quota, er := row.Policy.Snapshot.QuotaReached(row.Period.UploadBytes, row.Period.DownloadBytes)
		if er != nil {
			return ErrStorage
		}
		targets[n] = wgpolicykernel.Target{Policy: row.Policy.Snapshot, AddressIPv4: row.AddressIPv4, FirstObservedUnix: row.Policy.FirstObservedUnix}
		allowed[n] = !quota && p.connectionSeatAllows(row.Policy.Snapshot.Spec(), row.PublicKey) && (row.Policy.EffectiveDeadlineUnix == 0 || now.Before(time.Unix(row.Policy.EffectiveDeadlineUnix, 0)))
	}
	guard, err := lease.GuardFor(policyWatchdogTTL)
	if err != nil {
		return ErrDenied
	}
	res, err := i.kernel.ReconcileAdmissions(ctx, targets, allowed, clock, guard)
	if err != nil {
		return policyError(err)
	}
	if res.Changed > 0 {

		log.Printf("wireguard admissions changed=%d allowed=%d/%d counters_read_at=%s applied_at=%s", res.Changed, res.Allowed, res.Targets, observed.Format("15:04:05.000"), time.Now().Format("15:04:05.000"))
	}
	if observed.IsZero() || time.Since(observed) < 0 || time.Since(observed)+policyWatchdogTTL >= policyObservationBudget {
		return ErrDenied
	}
	i.fresh.Store(&policyFresh{observed: observed})
	return nil
}

func (e *Executor) RunPolicyWatchdog(ctx context.Context) error {
	if e == nil || e.policy == nil || ctx == nil {
		return ErrInvalid
	}
	p := e.policy
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	last := map[string]string{}
	report := func(id, step string, err error) {
		text := ""
		if err != nil {
			text = step + ": " + err.Error()
		}
		if text == last[id] {
			return
		}
		if text != "" {
			log.Printf("wireguard policy watchdog interface=%s failed: %s", id, text)
		} else {
			log.Printf("wireguard policy watchdog interface=%s recovered", id)
		}
		last[id] = text
	}
	for {
		for id, i := range p.interfaces {
			fresh := i.fresh.Load()
			lease, err := p.authority.AcquirePolicyRuntime(ctx)
			if err != nil {
				if er := i.kernel.BlockInterface(ctx, p.authority.negativeGuard()); er != nil && !errors.Is(er, wgpolicykernel.ErrGuardDenied) && !errors.Is(er, wgpolicykernel.ErrBusy) {
					report(id, "block", er)
				}
				continue
			}
			if fresh == nil || time.Since(fresh.observed) < 0 || time.Since(fresh.observed)+policyWatchdogTTL >= policyObservationBudget {
				lease.Close()
				continue
			}
			now, er := lease.Clock(ctx)
			if er != nil {
				lease.Close()
				continue
			}
			clock, er := wgpolicykernel.CaptureClock(now)
			if er != nil {
				lease.Close()
				continue
			}
			dataGuard, er := lease.GuardFor(policyWatchdogTTL)
			if er != nil {
				lease.Close()
				continue
			}
			guard := wgnative.MutationGuard(func(ctx context.Context) error {
				if i.fresh.Load() != fresh || time.Since(fresh.observed) < 0 || time.Since(fresh.observed)+policyWatchdogTTL >= policyObservationBudget {
					return ErrDenied
				}
				return dataGuard(ctx)
			})
			er = i.kernel.RenewWatchdog(ctx, clock, policyWatchdogTTL, guard)
			lease.Close()
			if er != nil && !errors.Is(er, wgpolicykernel.ErrBusy) && !errors.Is(er, wgpolicykernel.ErrGuardDenied) && !errors.Is(er, wgpolicykernel.ErrExpired) {
				report(id, "renew", er)
				continue
			}
			if er == nil {
				report(id, "", nil)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func keepsObservation(err error) bool {
	return err == nil || errors.Is(err, ErrBusy)
}
