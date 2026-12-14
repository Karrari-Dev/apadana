package wireguardexec

import (
	"bytes"
	"context"
	"math"
	"time"

	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func (e *Executor) recoveryReceipt(ctx context.Context, iface OwnedInterface, d wireguard.DecodedCommand, binding journal.CounterBinding, permit *Permit, receipt journal.Receipt) (journal.Receipt, error) {
	var policyEntry *policyInterface
	proved := false
	if e.policy != nil {
		var err error
		policyEntry, err = e.policy.entry(iface)
		if err != nil {
			return journal.Receipt{}, err
		}
		policyEntry.fresh.Store(nil)
		defer func() {
			if !proved {
				policyEntry.fresh.Store(nil)
			}
		}()
	}
	if err := permit.valid(ctx, e.nodeID, d.Digest); err != nil {
		return journal.Receipt{}, err
	}
	boot, err := recoveryBootID()
	if err != nil {
		return journal.Receipt{}, ErrNative
	}
	snapshot, err := e.journal.ReadNativeRecovery(ctx, iface.ID)
	if err != nil {
		return journal.Receipt{}, storageError(err)
	}
	if snapshot.State != "bound" || snapshot.Epoch == nil || snapshot.Epoch.BootID != boot || snapshot.Epoch.InterfaceIndex != int64(iface.Native.Index) || snapshot.Epoch.InterfaceIdentity != identity(e.nodeID, iface) {
		return journal.Receipt{}, ErrNative
	}
	if err := recoveryCurrent(snapshot.Resources, d, binding); err != nil {
		return journal.Receipt{}, err
	}
	terminal, err := e.journal.CheckCounterCommand(ctx, d.Envelope, identity(e.nodeID, iface), binding)
	if err != nil {
		return journal.Receipt{}, samplingStorageError(err)
	}
	if terminal {
		return journal.Receipt{}, ErrNative
	}
	psk, err := e.secrets.ResolvePSK(ctx, d.Envelope, *d.Peer.PresharedKeyRef)
	defer clear(psk[:])
	if err != nil || psk == ([32]byte{}) {
		return journal.Receipt{}, ErrSecret
	}
	peer := wgnative.Peer{PublicKey: d.Peer.PublicKey, AddressIPv4: d.Peer.AddressIPv4}
	observed, err := e.native.Observe(ctx, iface.Native, peer, &psk)
	if err != nil || !observed.Present || !observed.Matches || observed.AddressInUse {
		return journal.Receipt{}, ErrNative
	}
	reader, ok := e.native.(nativeCounterReader)
	if !ok {
		return journal.Receipt{}, ErrNative
	}
	observedAt := time.Now()
	lifetimes := make(map[[32]byte]string, len(snapshot.Resources))
	for _, r := range snapshot.Resources {
		if r.Counter != nil {
			lifetimes[r.PublicKey] = r.Counter.Latest.Lifetime
		}
	}
	values, err := e.continuousCounters(ctx, reader, iface.Native, lifetimes)
	if err != nil {
		return journal.Receipt{}, samplingError(err, ErrNative)
	}

	points, err := recoveryCounterPoints(values, snapshot.Resources)
	if err != nil {
		return journal.Receipt{}, err
	}
	var observedUnix int64
	if e.policy != nil {
		now, err := e.policy.authority.ObservationTime(ctx)
		if err != nil {
			return journal.Receipt{}, ErrDenied
		}
		observedUnix = now.Unix()
	}
	for start := 0; start < len(points); start += 256 {
		end := min(start+256, len(points))
		if observedUnix > 0 {
			err = e.journal.RecordCounterBatchObserved(ctx, points[start:end], observedUnix)
		} else {
			err = e.journal.RecordCounterBatch(ctx, points[start:end])
		}
		if err != nil {
			return journal.Receipt{}, samplingStorageError(err)
		}
	}
	if e.policy != nil {

		if err := e.policy.reconcile(ctx, iface, observedAt); err != nil {
			return journal.Receipt{}, err
		}
		if policyEntry.fresh.Load() == nil {

			return journal.Receipt{}, ErrDenied
		}
	}
	verified, err := e.native.Observe(ctx, iface.Native, peer, &psk)
	if err != nil || !verified.Present || !verified.Matches || verified.AddressInUse {
		return journal.Receipt{}, ErrNative
	}
	if err := permit.valid(ctx, e.nodeID, d.Digest); err != nil {
		return journal.Receipt{}, err
	}
	proved = true
	return receipt, nil
}

func recoveryCurrent(resources []wgepoch.Resource, d wireguard.DecodedCommand, binding journal.CounterBinding) error {
	found := false
	for _, r := range resources {
		if r.PeerState != "active" || r.Command.State != "completed" || r.Command.Operation != "ensure" {
			return ErrBusy
		}
		if r.Counter == nil || r.Counter.Latest.Terminal {
			return journal.ErrCounterMissing
		}
		if r.ResourceID != d.Envelope.ResourceID {
			continue
		}
		found = true
		if r.Generation != d.Envelope.Generation || r.Command.ID != d.Envelope.ID || r.Command.Revision != d.Envelope.Revision || r.Command.Digest != d.Digest || r.PublicKey != d.Peer.PublicKey || r.AddressIPv4 != d.Peer.AddressIPv4.String() || r.CredentialRevision != d.Peer.CredentialRevision || r.PSKRefID != d.Peer.PresharedKeyRef.ID || r.PSKRefVersion != d.Peer.PresharedKeyRef.Version || r.Counter.UserID != binding.UserID || r.Counter.Latest.Lifetime != binding.Lifetime {
			return journal.ErrConflict
		}
		if d.Policy.Valid() && (r.Policy == nil || r.Policy.CommandID != d.Envelope.ID || r.Policy.CommandRevision != d.Envelope.Revision || r.Policy.CommandDigest != d.Digest || !bytes.Equal(r.Policy.CanonicalPolicy, d.Policy.Canonical())) {
			return journal.ErrConflict
		}
	}
	if !found {
		return ErrForeign
	}
	return nil
}

func recoveryCounterPoints(values []wgnative.PeerCounters, resources []wgepoch.Resource) ([]journal.CounterPoint, error) {

	if len(values) > wireguard.MaxPeersPerInterface {
		return nil, ErrNative
	}
	byKey := make(map[[32]byte]wgnative.PeerCounters, len(values))
	for _, v := range values {
		if _, duplicate := byKey[v.PublicKey]; duplicate {
			return nil, ErrNative
		}
		if v.PublicKey == ([32]byte{}) || v.ReceiveBytes > math.MaxInt64 || v.TransmitBytes > math.MaxInt64 || !validSampleHandshake(v.LastHandshake) {
			return nil, ErrNative
		}
		byKey[v.PublicKey] = v
	}
	points := make([]journal.CounterPoint, 0, len(resources))
	for _, r := range resources {
		v, found := byKey[r.PublicKey]
		if !found || r.Counter == nil {
			return nil, ErrNative
		}
		points = append(points, journal.CounterPoint{Lifetime: r.Counter.Latest.Lifetime, UploadBytes: int64(v.ReceiveBytes), DownloadBytes: int64(v.TransmitBytes)})
	}
	return points, nil
}
