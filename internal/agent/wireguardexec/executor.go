package wireguardexec

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/effectlock"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

var (
	ErrInvalid           = errors.New("invalid wireguard executor configuration or command")
	ErrDenied            = errors.New("wireguard effect is not authorized")
	ErrBusy              = errors.New("wireguard executor capacity exhausted")
	ErrForeign           = errors.New("wireguard target is not owned by this resource")
	ErrSecret            = errors.New("wireguard secret is unavailable or invalid")
	ErrNative            = errors.New("wireguard native result is not verified")
	ErrStorage           = errors.New("wireguard durable state could not be confirmed")
	ErrClosed            = errors.New("wireguard executor is closed")
	ErrPolicyUnsupported = errors.New("wireguard policy executor is not configured")
)

type VerifiedCaller struct {
	nodeID, subjectID string
	verified          bool
}

type Permit struct {
	nodeID  string
	digest  [sha256.Size]byte
	digests [][sha256.Size]byte
	expires time.Time
	check   func(context.Context) error
	release func()
	once    sync.Once
}

func (p *Permit) accepts(digest [sha256.Size]byte) bool {
	if p == nil {
		return false
	}
	matched := subtle.ConstantTimeCompare(p.digest[:], digest[:])
	for i := range p.digests {
		matched |= subtle.ConstantTimeCompare(p.digests[i][:], digest[:])
	}
	return matched == 1
}

func (p *Permit) valid(ctx context.Context, nodeID string, digest [sha256.Size]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.check == nil || p.nodeID != nodeID || p.expires.IsZero() || !time.Now().Before(p.expires) || !p.accepts(digest) {
		return ErrDenied
	}
	if err := p.check(ctx); err != nil {
		return ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(p.expires) {
		return ErrDenied
	}
	return nil
}

func (p *Permit) close() {
	if p != nil {
		p.once.Do(func() {
			if p.release != nil {
				p.release()
			}
		})
	}
}

type Authority interface {
	Acquire(context.Context, VerifiedCaller, command.Command) (*Permit, error)
}

type OwnedInterface struct {
	ID, NamespaceID string
	Native          wgnative.Interface
	Pool            netip.Prefix
	IdentityPool    netip.Prefix
	ServerAddress   netip.Addr
}

type Resolver interface {
	Resolve(context.Context, string, string) (OwnedInterface, error)
}

type Secrets interface {
	ResolvePSK(context.Context, command.Command, wireguard.SecretRef) ([32]byte, error)
}

type Native interface {
	Observe(context.Context, wgnative.Interface, wgnative.Peer, *[32]byte) (wgnative.Observation, error)
	Ensure(context.Context, wgnative.Interface, wgnative.Peer, [32]byte, wgnative.MutationGuard) error
	Remove(context.Context, wgnative.Interface, [32]byte, wgnative.MutationGuard) error
}

type Executor struct {
	lifecycle          sync.Mutex
	closing            bool
	inflight           sync.WaitGroup
	closeOnce          sync.Once
	closeResult        error
	releaseCoordinator func()
	nodeID             string
	journal            *journal.Store
	resolver           Resolver
	native             Native
	authority          Authority
	secrets            Secrets
	resources          *effectlock.Group
	interfaces         *effectlock.Group
	all                chan struct{}
	ordinary           chan struct{}
	policy             *policyRuntime
	continuity         *counterContinuity
}

func New(nodeID string, store *journal.Store, resolver Resolver, native Native, authority Authority, secrets Secrets) (*Executor, error) {
	if !command.ValidID(nodeID) || store == nil || resolver == nil || native == nil || authority == nil || secrets == nil {
		return nil, ErrInvalid
	}
	releaseCoordinator, err := store.ClaimPeerCoordinator(nodeID)
	if err != nil {
		return nil, storageError(err)
	}
	resources, err := effectlock.New(64)
	if err != nil {
		releaseCoordinator()
		return nil, ErrInvalid
	}
	interfaces, err := effectlock.New(64)
	if err != nil {
		releaseCoordinator()
		return nil, ErrInvalid
	}
	return &Executor{releaseCoordinator: releaseCoordinator, nodeID: nodeID, journal: store, resolver: resolver, native: native, authority: authority, secrets: secrets, resources: resources, interfaces: interfaces, all: make(chan struct{}, 64), ordinary: make(chan struct{}, 48), continuity: newCounterContinuity(CounterContinuityPath)}, nil
}

func (e *Executor) Close() error {
	if e == nil {
		return ErrInvalid
	}
	e.closeOnce.Do(func() {
		e.lifecycle.Lock()
		e.closing = true
		e.lifecycle.Unlock()
		e.inflight.Wait()
		if e.policy != nil {
			e.closeResult = e.policy.close()
		}
		e.releaseCoordinator()
	})
	return e.closeResult
}

func (e *Executor) admit(remove bool) (func(), error) {
	if !remove {
		select {
		case e.ordinary <- struct{}{}:
		default:
			return nil, ErrBusy
		}
	}
	select {
	case e.all <- struct{}{}:
		return func() {
			<-e.all
			if !remove {
				<-e.ordinary
			}
		}, nil
	default:
		if !remove {
			<-e.ordinary
		}
		return nil, ErrBusy
	}
}

func recordedPool(iface OwnedInterface) netip.Prefix {
	if iface.IdentityPool.IsValid() {
		return iface.IdentityPool
	}
	return iface.Pool
}

func identity(nodeID string, iface OwnedInterface) [sha256.Size]byte {
	h := sha256.New()
	for _, value := range []string{"apadana.wireguard.interface.v1", nodeID, iface.ID, iface.NamespaceID, recordedPool(iface).String(), iface.ServerAddress.String()} {
		h.Write([]byte(value))
		h.Write([]byte{0})
	}
	h.Write(iface.Native.PublicKey[:])
	var result [sha256.Size]byte
	copy(result[:], h.Sum(nil))
	return result
}

func storageError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	for _, known := range []error{journal.ErrStale, journal.ErrConflict, journal.ErrWrongNode, journal.ErrClosed, journal.ErrCoordinatorOwned, journal.ErrPeerBindingMissing, journal.ErrPeerTargetConflict, journal.ErrPeerOwnershipConflict, journal.ErrPeerRetired, journal.ErrPeerRetirementRequired} {
		if errors.Is(err, known) {
			return known
		}
	}
	return fmt.Errorf("%w: %v", ErrStorage, err)
}

func (e *Executor) Apply(ctx context.Context, caller VerifiedCaller, incoming command.Command) (journal.Receipt, error) {
	return e.apply(ctx, caller, incoming, nil, false, false)
}

func (e *Executor) apply(ctx context.Context, caller VerifiedCaller, incoming command.Command, counter *journal.CounterBinding, recovery, restore bool) (journal.Receipt, error) {
	if e == nil || !caller.verified || caller.nodeID != e.nodeID || !command.ValidID(caller.subjectID) {
		return journal.Receipt{}, ErrDenied
	}
	if ctx == nil {
		return journal.Receipt{}, ErrInvalid
	}
	e.lifecycle.Lock()
	if e.closing {
		e.lifecycle.Unlock()
		return journal.Receipt{}, ErrClosed
	}
	e.inflight.Add(1)
	e.lifecycle.Unlock()
	defer e.inflight.Done()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	decoded, err := wireguard.DecodePeerCommand(incoming)
	if err != nil || decoded.Envelope.NodeID != e.nodeID {
		return journal.Receipt{}, ErrInvalid
	}
	c := decoded.Envelope
	if recovery && restore || restore && (c.Operation != "ensure" || counter == nil) || recovery && (c.Operation != "ensure" || c.Generation != 1 || c.Revision != 1 || counter == nil) {
		return journal.Receipt{}, ErrInvalid
	}

	if decoded.Policy.Valid() && e.policy == nil {
		return journal.Receipt{}, ErrPolicyUnsupported
	}
	if e.policy != nil && !decoded.Policy.Valid() && c.Operation == "ensure" {
		return journal.Receipt{}, ErrPolicyUnsupported
	}
	if e.policy != nil && counter == nil {
		return journal.Receipt{}, ErrPolicyUnsupported
	}
	if counter != nil && !validAccountedBinding(*counter, c) {
		return journal.Receipt{}, ErrInvalid
	}
	permit, err := e.authority.Acquire(ctx, caller, c)
	if err != nil {
		return journal.Receipt{}, ErrDenied
	}
	defer permit.close()
	if err := permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
		return journal.Receipt{}, err
	}
	leave, err := e.admit(c.Operation == "remove")
	if err != nil {
		return journal.Receipt{}, err
	}
	defer leave()
	unlockResource, err := e.resources.Acquire(ctx, c.ResourceID, c.Operation == "remove")
	if err != nil {
		return journal.Receipt{}, err
	}
	defer unlockResource()
	iface, err := e.resolver.Resolve(ctx, e.nodeID, decoded.Peer.InterfaceID)
	if err != nil || iface.ID != decoded.Peer.InterfaceID || !command.ValidID(iface.NamespaceID) || iface.Native.PublicKey == ([32]byte{}) || iface.Native.Index <= 0 || iface.Native.Name == "" || wireguard.ValidatePlacement(decoded.Peer, iface.Pool, iface.ServerAddress) != nil {
		return journal.Receipt{}, ErrInvalid
	}
	unlockInterface, err := e.interfaces.Acquire(ctx, iface.ID, c.Operation == "remove")
	if err != nil {
		return journal.Receipt{}, err
	}
	defer unlockInterface()
	if err := permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
		return journal.Receipt{}, err
	}
	stamp := identity(e.nodeID, iface)
	view, err := e.journal.LookupPeer(ctx, c, stamp)
	if err != nil {
		return journal.Receipt{}, storageError(err)
	}
	if view.Reservation != nil && view.Reservation.Receipt != nil {
		if recovery {
			return e.recoveryReceipt(ctx, iface, decoded, *counter, permit, *view.Reservation.Receipt)
		}
		if restore {
			if err := e.restoreAbsent(ctx, iface, decoded, permit); err != nil {
				return journal.Receipt{}, err
			}
			if e.policy != nil {
				if err := e.policy.prepare(ctx, iface, decoded, *counter, permit); err != nil {
					return journal.Receipt{}, err
				}
			}
		}
		if counter != nil {
			if err := e.accountedReplay(ctx, c, stamp, *counter); err != nil {
				return journal.Receipt{}, err
			}
		}
		return *view.Reservation.Receipt, nil
	}
	peer := wgnative.Peer{PublicKey: decoded.Peer.PublicKey, AddressIPv4: decoded.Peer.AddressIPv4}
	var psk [32]byte
	var expected *[32]byte
	if c.Operation == "ensure" {
		psk, err = e.secrets.ResolvePSK(ctx, c, *decoded.Peer.PresharedKeyRef)
		defer clear(psk[:])
		if err != nil || psk == ([32]byte{}) {
			return journal.Receipt{}, ErrSecret
		}
		expected = &psk
	}
	observed, err := e.native.Observe(ctx, iface.Native, peer, expected)
	if err != nil {
		return journal.Receipt{}, ErrNative
	}

	if c.Operation == "ensure" && view.Binding == nil && observed.AddressInUse && observed.StaleKey != ([32]byte{}) && observed.StaleKey != peer.PublicKey {
		retired, retiredErr := e.journal.ObservedPeerRetired(ctx, iface.ID, observed.StaleKey)
		if retiredErr != nil {
			return journal.Receipt{}, storageError(retiredErr)
		}
		if retired {
			if err = permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
				return journal.Receipt{}, err
			}
			guard := wgnative.MutationGuard(func(effectContext context.Context) error {
				return permit.valid(effectContext, e.nodeID, decoded.Digest)
			})
			if err = e.native.Remove(ctx, iface.Native, observed.StaleKey, guard); err != nil {
				if errors.Is(err, wgnative.ErrGuardDenied) {
					return journal.Receipt{}, ErrDenied
				}
				return journal.Receipt{}, ErrNative
			}
			observed, err = e.native.Observe(ctx, iface.Native, peer, expected)
			if err != nil {
				return journal.Receipt{}, ErrNative
			}
		}
	}
	leftover := view.Binding == nil
	if !leftover && view.Binding.State == "reserved" && counter != nil && observed.Present && c.Operation == "ensure" {
		_, counterErr := e.journal.CheckCounterBinding(ctx, *counter)
		if counterErr != nil && !errors.Is(counterErr, journal.ErrCounterMissing) {
			return journal.Receipt{}, samplingStorageError(counterErr)
		}
		if errors.Is(counterErr, journal.ErrCounterMissing) {
			leftover, err = e.journal.PeerKeyRetiredBy(ctx, iface.ID, peer.PublicKey, c.ResourceID, c.Generation)
			if err != nil {
				return journal.Receipt{}, storageError(err)
			}
		}
	}
	if leftover && observed.Present && !observed.AddressInUse && c.Operation == "ensure" {
		owned, ownedErr := e.journal.PeerKeyRetiredBy(ctx, iface.ID, peer.PublicKey, c.ResourceID, c.Generation)
		if ownedErr != nil {
			return journal.Receipt{}, storageError(ownedErr)
		}
		if !owned {
			return journal.Receipt{}, ErrForeign
		}
		if err = permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
			return journal.Receipt{}, err
		}
		guard := wgnative.MutationGuard(func(effectContext context.Context) error {
			return permit.valid(effectContext, e.nodeID, decoded.Digest)
		})
		if err = e.native.Remove(ctx, iface.Native, peer.PublicKey, guard); err != nil {
			if errors.Is(err, wgnative.ErrGuardDenied) {
				return journal.Receipt{}, ErrDenied
			}
			return journal.Receipt{}, ErrNative
		}
		observed, err = e.native.Observe(ctx, iface.Native, peer, expected)
		if err != nil || observed.Present || observed.AddressInUse {
			return journal.Receipt{}, ErrNative
		}
	} else if view.Binding == nil && (observed.Present || observed.AddressInUse) {
		return journal.Receipt{}, ErrForeign
	}
	if c.Operation == "ensure" && observed.AddressInUse {
		return journal.Receipt{}, ErrForeign
	}
	if err := permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
		return journal.Receipt{}, err
	}
	reserved, err := e.journal.ReservePeer(ctx, c, stamp)
	if err != nil {
		return journal.Receipt{}, storageError(err)
	}
	if reserved.Receipt != nil {
		if recovery {
			return e.recoveryReceipt(ctx, iface, decoded, *counter, permit, *reserved.Receipt)
		}
		if counter != nil {
			if err := e.accountedReplay(ctx, c, stamp, *counter); err != nil {
				return journal.Receipt{}, err
			}
		}
		return *reserved.Receipt, nil
	}
	if counter != nil {
		if e.policy != nil && c.Operation == "remove" && observed.Present {
			if err := e.policy.quiesce(ctx, iface, decoded, permit, false); err != nil {
				return journal.Receipt{}, err
			}
		}
		if err := e.accountedPrepare(ctx, c, stamp, *counter, iface.Native, peer.PublicKey, observed.Present); err != nil {
			return journal.Receipt{}, err
		}
	}
	if e.policy != nil {
		if counter == nil {
			return journal.Receipt{}, ErrPolicyUnsupported
		}
		if c.Operation == "ensure" {
			if err := e.policy.prepare(ctx, iface, decoded, *counter, permit); err != nil {
				return journal.Receipt{}, err
			}
		}
	}
	needsWrite := c.Operation == "ensure" && !observed.Matches || c.Operation == "remove" && observed.Present
	if needsWrite {
		if err := permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
			return journal.Receipt{}, err
		}
		guard := wgnative.MutationGuard(func(effectContext context.Context) error {
			return permit.valid(effectContext, e.nodeID, decoded.Digest)
		})
		if c.Operation == "ensure" {
			err = e.native.Ensure(ctx, iface.Native, peer, psk, guard)
		} else {
			err = e.native.Remove(ctx, iface.Native, peer.PublicKey, guard)
		}
		if err != nil {
			if errors.Is(err, wgnative.ErrGuardDenied) {
				return journal.Receipt{}, ErrDenied
			}
			return journal.Receipt{}, ErrNative
		}
		verified, err := e.native.Observe(ctx, iface.Native, peer, expected)
		if err != nil || c.Operation == "ensure" && (!verified.Present || !verified.Matches || verified.AddressInUse) || c.Operation == "remove" && verified.Present {
			return journal.Receipt{}, ErrNative
		}
	} else if c.Operation == "ensure" && !observed.Present {

		return journal.Receipt{}, ErrNative
	}
	if e.policy != nil {
		if c.Operation == "ensure" {
			if err := e.policy.admit(ctx, iface, decoded, permit); err != nil {
				return journal.Receipt{}, err
			}
		} else if err := e.policy.quiesce(ctx, iface, decoded, permit, true); err != nil {
			return journal.Receipt{}, err
		}
	}
	if err := permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
		return journal.Receipt{}, err
	}
	var receipt journal.Receipt
	if counter != nil && c.Operation == "remove" {
		receipt, err = e.journal.CompletePeerAndCounter(ctx, c, stamp, *counter)
	} else {
		receipt, err = e.journal.CompletePeer(ctx, c, stamp)
	}
	if err != nil {
		if counter != nil {
			return journal.Receipt{}, samplingStorageError(err)
		}
		return journal.Receipt{}, storageError(err)
	}
	if recovery {
		return e.recoveryReceipt(ctx, iface, decoded, *counter, permit, receipt)
	}
	return receipt, nil
}
