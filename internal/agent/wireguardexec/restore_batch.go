package wireguardexec

import (
	"context"
	"log"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const (
	restoreRowWorkers = 8
	MaxRestoreBatch   = 1000
	nativeChunk       = 200
)

func (e *Executor) RestoreBatch(ctx context.Context, caller VerifiedCaller, items []FreshEnsure) ([]FreshOutcome, error) {
	if e == nil || !caller.verified || caller.nodeID != e.nodeID || !command.ValidID(caller.subjectID) || len(items) < 1 || len(items) > MaxRestoreBatch {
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
	defer e.policy.verifyNext()
	out := make([]FreshOutcome, len(items))
	rows := make([]freshRow, 0, len(items))
	defer func() {
		for i := range rows {
			clear(rows[i].psk[:])
		}
	}()
	rowsStarted := time.Now()
	built := make([]freshRow, len(items))
	good := make([]bool, len(items))
	var group sync.WaitGroup
	next := make(chan int)
	for w := 0; w < restoreRowWorkers; w++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := range next {
				built[i], good[i] = e.restoreRow(ctx, items[i], i)
			}
		}()
	}
	for i := range items {
		out[i].ID = items[i].Command.ID
		next <- i
	}
	close(next)
	group.Wait()
	var iface OwnedInterface
	for i := range built {
		row := built[i]
		if !good[i] || iface.ID != "" && row.iface.ID != iface.ID {
			clear(row.psk[:])
			continue
		}
		iface = row.iface
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return out, nil
	}
	rowTime := time.Since(rowsStarted)
	started := time.Now()
	var observed, written time.Duration
	peers := make([]wgnative.Peer, len(rows))
	psks := make([][32]byte, len(rows))
	for i := range rows {
		peers[i], psks[i] = rows[i].peer, rows[i].psk
	}
	seen, err := observeChunks(ctx, native, iface, peers, psks)
	if err != nil || len(seen) != len(rows) {
		return out, ErrNative
	}
	observed = time.Since(started)
	writePeers := make([]wgnative.Peer, 0, len(rows))
	writePSKs := make([][32]byte, 0, len(rows))
	writeCmds := make([]command.Command, 0, len(rows))
	writeAt := make([]int, 0, len(rows))
	for i := range rows {
		switch {
		case seen[i].AddressInUse:
		case seen[i].Present && seen[i].Matches:
			rows[i].ready = true
		case !seen[i].Present:
			writePeers = append(writePeers, rows[i].peer)
			writePSKs = append(writePSKs, rows[i].psk)
			writeCmds = append(writeCmds, rows[i].decoded.Envelope)
			writeAt = append(writeAt, i)
		}
	}
	if len(writePeers) > 0 {
		for start := 0; start < len(writePeers); start += nativeChunk {
			end := min(start+nativeChunk, len(writePeers))
			if err = e.writeFresh(ctx, caller, batchAuth, native, iface, writePeers[start:end], writePSKs[start:end], writeCmds[start:end]); err != nil && len(writePeers) == 1 {
				return out, err
			}
		}
		checked, checkErr := observeChunks(ctx, native, iface, writePeers, writePSKs)
		if checkErr != nil || len(checked) != len(writePeers) {
			return out, ErrNative
		}
		for n, at := range writeAt {
			if checked[n].Present && checked[n].Matches && !checked[n].AddressInUse {
				rows[at].ready = true
			}
		}
	}
	written = time.Since(started)
	if err = e.preparePolicies(ctx, caller, batchAuth, rows); err != nil {
		return out, err
	}
	ready := 0
	for i := range rows {
		if rows[i].ready {
			out[rows[i].index].OK = true
			ready++
		}
	}
	log.Printf("wireguard restore batch peers=%d rows=%s written=%d ready=%d read=%s write=%s policy=%s", len(rows), rowTime.Round(time.Millisecond), len(writePeers), ready, observed.Round(time.Millisecond), (written - observed).Round(time.Millisecond), (time.Since(started) - written).Round(time.Millisecond))
	return out, nil
}

func (e *Executor) restoreRow(ctx context.Context, item FreshEnsure, index int) (freshRow, bool) {
	decoded, err := wireguard.DecodePeerCommand(item.Command)
	if err != nil || decoded.Envelope.NodeID != e.nodeID || decoded.Envelope.Operation != "ensure" || decoded.Peer.PresharedKeyRef == nil {
		return freshRow{}, false
	}
	if decoded.Policy.Valid() != (e.policy != nil) || !validAccountedBinding(item.Binding, decoded.Envelope) {
		return freshRow{}, false
	}
	iface, err := e.resolver.Resolve(ctx, e.nodeID, decoded.Peer.InterfaceID)
	if err != nil || iface.ID != decoded.Peer.InterfaceID || !command.ValidID(iface.NamespaceID) || iface.Native.PublicKey == ([32]byte{}) || iface.Native.Index <= 0 || iface.Native.Name == "" || wireguard.ValidatePlacement(decoded.Peer, iface.Pool, iface.ServerAddress) != nil {
		return freshRow{}, false
	}
	stamp := identity(e.nodeID, iface)
	view, err := e.journal.LookupPeer(ctx, decoded.Envelope, stamp)
	if err != nil || view.Reservation == nil || view.Reservation.Receipt == nil {
		return freshRow{}, false
	}
	if e.accountedReplay(ctx, decoded.Envelope, stamp, item.Binding) != nil {
		return freshRow{}, false
	}
	psk, err := e.secrets.ResolvePSK(ctx, decoded.Envelope, *decoded.Peer.PresharedKeyRef)
	if err != nil || psk == ([32]byte{}) {
		clear(psk[:])
		return freshRow{}, false
	}
	return freshRow{index: index, decoded: decoded, binding: item.Binding, peer: wgnative.Peer{PublicKey: decoded.Peer.PublicKey, AddressIPv4: decoded.Peer.AddressIPv4}, psk: psk, iface: iface, stamp: stamp}, true
}

func observeChunks(ctx context.Context, native batchNative, iface OwnedInterface, peers []wgnative.Peer, psks [][32]byte) ([]wgnative.Observation, error) {
	out := make([]wgnative.Observation, 0, len(peers))
	for start := 0; start < len(peers); start += nativeChunk {
		end := min(start+nativeChunk, len(peers))
		seen, err := native.ObserveMany(ctx, iface.Native, peers[start:end], psks[start:end])
		if err != nil || len(seen) != end-start {
			return nil, ErrNative
		}
		out = append(out, seen...)
	}
	return out, nil
}
