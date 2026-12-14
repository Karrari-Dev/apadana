package wireguardexec

import (
	"context"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

type FreshEnsure struct {
	Command command.Command
	Binding journal.CounterBinding
}

type FreshOutcome struct {
	ID string
	OK bool
}

type batchNative interface {
	EnsureMany(context.Context, wgnative.Interface, []wgnative.Peer, [][32]byte, wgnative.MutationGuard) error
	ObserveMany(context.Context, wgnative.Interface, []wgnative.Peer, [][32]byte) ([]wgnative.Observation, error)
}

type batchAuthority interface {
	AcquireBatch(context.Context, VerifiedCaller, []command.Command) (*Permit, error)
}

type freshRow struct {
	index   int
	decoded wireguard.DecodedCommand
	binding journal.CounterBinding
	peer    wgnative.Peer
	psk     [32]byte
	iface   OwnedInterface
	stamp   [32]byte
	write   bool
	ready   bool
	settled bool
}

func (e *Executor) ApplyFreshBatch(ctx context.Context, caller VerifiedCaller, items []FreshEnsure) ([]FreshOutcome, error) {
	if e == nil || !caller.verified || caller.nodeID != e.nodeID || !command.ValidID(caller.subjectID) || len(items) < 2 || len(items) > 200 {
		return nil, ErrDenied
	}
	native, nativeOK := e.native.(batchNative)
	batchAuth, authOK := e.authority.(batchAuthority)
	if !nativeOK || !authOK || ctx == nil {
		return nil, ErrNative
	}
	e.lifecycle.Lock()
	if e.closing {
		e.lifecycle.Unlock()
		return nil, ErrClosed
	}
	e.inflight.Add(1)
	e.lifecycle.Unlock()
	defer e.inflight.Done()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	leave, err := e.admit(false)
	if err != nil {
		return nil, err
	}
	defer leave()
	out := make([]FreshOutcome, len(items))
	rows := make([]freshRow, 0, len(items))
	var iface OwnedInterface
	for i, item := range items {
		out[i].ID = item.Command.ID
		row, rowErr := e.freshRow(ctx, caller, item, i)
		if rowErr != nil || row.index < 0 {
			continue
		}
		if iface.ID == "" {
			iface = row.iface
		} else if row.iface.ID != iface.ID {
			continue
		}
		rows = append(rows, row)
	}
	defer func() {
		for i := range rows {
			clear(rows[i].psk[:])
		}
	}()
	if len(rows) == 0 {
		return out, nil
	}
	pending := make([]int, 0, len(rows))
	for i := range rows {
		if !rows[i].settled {
			pending = append(pending, i)
		}
	}
	if len(pending) > 0 {
		peers := make([]wgnative.Peer, len(pending))
		psks := make([][32]byte, len(pending))
		for n, at := range pending {
			peers[n] = rows[at].peer
			psks[n] = rows[at].psk
		}
		seen, observeErr := native.ObserveMany(ctx, iface.Native, peers, psks)
		if observeErr != nil || len(seen) != len(pending) {
			return out, ErrNative
		}
		for n, at := range pending {
			if seen[n].AddressInUse || (seen[n].Present && !seen[n].Matches) {
				continue
			}
			if !seen[n].Present {
				rows[at].write = true
			}
			if err = e.prepareFresh(ctx, caller, &rows[at], seen[n].Present); err != nil {
				rows[at].write = false
				rows[at].ready = false
				continue
			}
			if seen[n].Matches {
				rows[at].ready = true
				rows[at].write = false
			}
		}
		if err = e.preparePolicies(ctx, caller, batchAuth, rows); err != nil {
			return out, err
		}
	}
	writePeers := make([]wgnative.Peer, 0, len(rows))
	writePSKs := make([][32]byte, 0, len(rows))
	writeCmds := make([]command.Command, 0, len(rows))
	writeAt := make([]int, 0, len(rows))
	for i := range rows {
		if !rows[i].write {
			continue
		}
		writePeers = append(writePeers, rows[i].peer)
		writePSKs = append(writePSKs, rows[i].psk)
		writeCmds = append(writeCmds, rows[i].decoded.Envelope)
		writeAt = append(writeAt, i)
	}
	if len(writePeers) > 0 {
		if err = e.writeFresh(ctx, caller, batchAuth, native, iface, writePeers, writePSKs, writeCmds); err != nil && len(writePeers) == 1 {
			return out, err
		}
		checked, checkErr := native.ObserveMany(ctx, iface.Native, writePeers, writePSKs)
		if checkErr != nil || len(checked) != len(writePeers) {
			return out, ErrNative
		}
		for n, at := range writeAt {
			if checked[n].Present && checked[n].Matches && !checked[n].AddressInUse {
				rows[at].ready = true
			}
		}
	}
	if err = e.admitPolicies(ctx, caller, batchAuth, rows); err != nil {
		return out, err
	}
	for i := range rows {
		if !rows[i].ready {
			continue
		}
		if !rows[i].settled {
			if err = e.finishFresh(ctx, caller, &rows[i]); err != nil {
				continue
			}
		}
		out[rows[i].index].OK = true
	}
	return out, nil
}

func (e *Executor) freshRow(ctx context.Context, caller VerifiedCaller, item FreshEnsure, index int) (freshRow, error) {
	decoded, err := wireguard.DecodePeerCommand(item.Command)
	if err != nil || decoded.Envelope.NodeID != e.nodeID || decoded.Envelope.Operation != "ensure" {
		return freshRow{index: -1}, nil
	}
	if decoded.Policy.Valid() && e.policy == nil || e.policy != nil && !decoded.Policy.Valid() || !validAccountedBinding(item.Binding, decoded.Envelope) {
		return freshRow{index: -1}, nil
	}
	if decoded.Peer.PresharedKeyRef == nil {
		return freshRow{index: -1}, nil
	}
	iface, err := e.resolver.Resolve(ctx, e.nodeID, decoded.Peer.InterfaceID)
	if err != nil || iface.ID != decoded.Peer.InterfaceID || !command.ValidID(iface.NamespaceID) || iface.Native.PublicKey == ([32]byte{}) || iface.Native.Index <= 0 || iface.Native.Name == "" || wireguard.ValidatePlacement(decoded.Peer, iface.Pool, iface.ServerAddress) != nil {
		return freshRow{index: -1}, nil
	}
	stamp := identity(e.nodeID, iface)
	view, err := e.journal.LookupPeer(ctx, decoded.Envelope, stamp)
	if err != nil {
		return freshRow{index: -1}, storageError(err)
	}
	row := freshRow{index: index, decoded: decoded, binding: item.Binding, peer: wgnative.Peer{PublicKey: decoded.Peer.PublicKey, AddressIPv4: decoded.Peer.AddressIPv4}, iface: iface, stamp: stamp}
	if view.Reservation != nil && view.Reservation.Receipt != nil {
		if err = e.accountedReplay(ctx, decoded.Envelope, stamp, item.Binding); err != nil {
			return freshRow{index: -1}, nil
		}
		row.ready = true
		row.settled = true
		return row, nil
	}
	psk, err := e.secrets.ResolvePSK(ctx, decoded.Envelope, *decoded.Peer.PresharedKeyRef)
	if err != nil || psk == ([32]byte{}) {
		clear(psk[:])
		return freshRow{index: -1}, nil
	}
	row.psk = psk
	return row, nil
}

func (e *Executor) prepareFresh(ctx context.Context, caller VerifiedCaller, row *freshRow, present bool) error {
	permit, err := e.authority.Acquire(ctx, caller, row.decoded.Envelope)
	if err != nil {
		return err
	}
	defer permit.close()
	if err = permit.valid(ctx, e.nodeID, row.decoded.Digest); err != nil {
		return err
	}
	if _, err = e.journal.ReservePeer(ctx, row.decoded.Envelope, row.stamp); err != nil {
		return storageError(err)
	}
	if err = e.accountedPrepare(ctx, row.decoded.Envelope, row.stamp, row.binding, row.iface.Native, row.peer.PublicKey, present); err != nil {
		return err
	}
	return nil
}

func (e *Executor) preparePolicies(ctx context.Context, caller VerifiedCaller, authority batchAuthority, rows []freshRow) error {
	if e.policy == nil {
		return nil
	}
	chosen := make([]freshRow, 0, len(rows))
	for i := range rows {
		if rows[i].settled || (!rows[i].write && !rows[i].ready) {
			continue
		}
		chosen = append(chosen, rows[i])
	}
	if len(chosen) == 0 {
		return nil
	}
	if len(chosen) == 1 {
		permit, err := e.authority.Acquire(ctx, caller, chosen[0].decoded.Envelope)
		if err != nil {
			return err
		}
		defer permit.close()
		return e.policy.prepare(ctx, chosen[0].iface, chosen[0].decoded, chosen[0].binding, permit)
	}
	cmds := make([]command.Command, len(chosen))
	for i := range chosen {
		cmds[i] = chosen[i].decoded.Envelope
	}
	permit, err := authority.AcquireBatch(ctx, caller, cmds)
	if err != nil {
		return err
	}
	defer permit.close()
	return e.policy.prepareMany(ctx, chosen[0].iface, chosen, permit)
}

func (e *Executor) admitPolicies(ctx context.Context, caller VerifiedCaller, authority batchAuthority, rows []freshRow) error {
	if e.policy == nil {
		return nil
	}
	chosen := make([]freshRow, 0, len(rows))
	for i := range rows {
		if rows[i].ready && !rows[i].settled {
			chosen = append(chosen, rows[i])
		}
	}
	if len(chosen) == 0 {
		return nil
	}
	if len(chosen) == 1 {
		permit, err := e.authority.Acquire(ctx, caller, chosen[0].decoded.Envelope)
		if err != nil {
			return err
		}
		defer permit.close()
		return e.policy.admit(ctx, chosen[0].iface, chosen[0].decoded, permit)
	}
	cmds := make([]command.Command, len(chosen))
	for i := range chosen {
		cmds[i] = chosen[i].decoded.Envelope
	}
	permit, err := authority.AcquireBatch(ctx, caller, cmds)
	if err != nil {
		return err
	}
	defer permit.close()
	return e.policy.admitMany(ctx, chosen[0].iface, chosen, permit)
}

func (e *Executor) finishFresh(ctx context.Context, caller VerifiedCaller, row *freshRow) error {
	permit, err := e.authority.Acquire(ctx, caller, row.decoded.Envelope)
	if err != nil {
		return err
	}
	defer permit.close()
	if err = permit.valid(ctx, e.nodeID, row.decoded.Digest); err != nil {
		return err
	}
	if _, err = e.journal.CompletePeer(ctx, row.decoded.Envelope, row.stamp); err != nil {
		return storageError(err)
	}
	return nil
}

func (e *Executor) writeFresh(ctx context.Context, caller VerifiedCaller, authority batchAuthority, native batchNative, iface OwnedInterface, peers []wgnative.Peer, psks [][32]byte, cmds []command.Command) error {
	if len(peers) == 1 {
		permit, err := e.authority.Acquire(ctx, caller, cmds[0])
		if err != nil {
			return err
		}
		defer permit.close()
		decoded, err := wireguard.DecodePeerCommand(cmds[0])
		if err != nil {
			return ErrInvalid
		}
		guard := wgnative.MutationGuard(func(effect context.Context) error {
			return permit.valid(effect, e.nodeID, decoded.Digest)
		})
		unlock, err := e.interfaces.Acquire(ctx, iface.ID, false)
		if err != nil {
			return err
		}
		err = e.native.Ensure(ctx, iface.Native, peers[0], psks[0], guard)
		unlock()
		return err
	}
	permit, err := authority.AcquireBatch(ctx, caller, cmds)
	if err != nil {
		return err
	}
	defer permit.close()
	decoded, err := wireguard.DecodePeerCommand(cmds[0])
	if err != nil {
		return ErrInvalid
	}
	guard := wgnative.MutationGuard(func(effect context.Context) error {
		return permit.valid(effect, e.nodeID, decoded.Digest)
	})
	unlock, err := e.interfaces.Acquire(ctx, iface.ID, false)
	if err != nil {
		return err
	}
	err = native.EnsureMany(ctx, iface.Native, peers, psks, guard)
	unlock()
	if err == nil || len(peers) < 2 {
		return err
	}
	mid := len(peers) / 2
	leftErr := e.writeFresh(ctx, caller, authority, native, iface, peers[:mid], psks[:mid], cmds[:mid])
	rightErr := e.writeFresh(ctx, caller, authority, native, iface, peers[mid:], psks[mid:], cmds[mid:])
	if leftErr != nil {
		return leftErr
	}
	return rightErr
}
