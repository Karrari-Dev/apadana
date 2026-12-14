package wireguardexec

import (
	"context"
	"errors"

	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func (e *Executor) restoreAbsent(ctx context.Context, iface OwnedInterface, decoded wireguard.DecodedCommand, permit *Permit) error {
	c := decoded.Envelope
	if c.Operation != "ensure" || decoded.Peer.PresharedKeyRef == nil {
		return ErrInvalid
	}
	peer := wgnative.Peer{PublicKey: decoded.Peer.PublicKey, AddressIPv4: decoded.Peer.AddressIPv4}
	observed, err := e.native.Observe(ctx, iface.Native, peer, nil)
	if err != nil {
		return ErrNative
	}
	if observed.Present {
		return nil
	}
	if observed.AddressInUse {
		return ErrForeign
	}
	if err = permit.valid(ctx, e.nodeID, decoded.Digest); err != nil {
		return err
	}
	psk, err := e.secrets.ResolvePSK(ctx, c, *decoded.Peer.PresharedKeyRef)
	defer clear(psk[:])
	if err != nil || psk == ([32]byte{}) {
		return ErrSecret
	}
	guard := wgnative.MutationGuard(func(effectContext context.Context) error {
		return permit.valid(effectContext, e.nodeID, decoded.Digest)
	})
	if err = e.native.Ensure(ctx, iface.Native, peer, psk, guard); err != nil {
		if errors.Is(err, wgnative.ErrGuardDenied) {
			return ErrDenied
		}
		return ErrNative
	}
	verified, err := e.native.Observe(ctx, iface.Native, peer, &psk)
	if err != nil || !verified.Present || !verified.Matches || verified.AddressInUse {
		return ErrNative
	}
	return permit.valid(ctx, e.nodeID, decoded.Digest)
}
