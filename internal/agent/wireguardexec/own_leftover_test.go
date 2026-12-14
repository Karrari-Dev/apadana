package wireguardexec

import (
	"context"
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestNextGenerationAdoptsItsOwnLeftoverKernelPeer(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.executor.Apply(ctx, caller(), intent(t, 1, 1, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.executor.Apply(ctx, caller(), intent(t, 2, 2, 1, "remove")); err != nil {
		t.Fatal(err)
	}
	r.native.peers[fixturePeerKey] = fakePeer{wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}, fixturePSK}
	next := intent(t, 3, 1, 2, "ensure")
	before := r.native.ensures
	if _, err := r.executor.Apply(ctx, caller(), next); err != nil {
		t.Fatalf("own leftover peer was refused: %v", err)
	}
	view, err := r.store.LookupPeer(ctx, next, identity(node, r.resolver.value))
	if err != nil || view.Binding == nil || view.Binding.Generation != 2 {
		t.Fatal("the next generation was not bound")
	}
	if r.native.ensures != before+1 {
		t.Fatal("the leftover peer was kept with its old counters instead of being added fresh")
	}
}

func TestReservedNextGenerationReplacesItsOwnLeftoverKernelPeer(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
		t.Fatal(err)
	}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "remove"), b); err != nil {
		t.Fatal(err)
	}
	n.peers[fixturePeerKey] = fakePeer{wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.PrefixFrom(r.resolver.value.ServerAddress.Next(), 32)}, fixturePSK}
	next := intent(t, 3, 1, 2, "ensure")
	if _, err := r.store.ReservePeer(ctx, next, identity(node, r.resolver.value)); err != nil {
		t.Fatal(err)
	}
	b2 := b
	b2.Lifetime = "88888888-8888-4888-8888-888888888888"
	b2.Generation = 2
	before := n.ensures
	if _, err := r.executor.ApplyAccounted(ctx, caller(), next, b2); err != nil {
		t.Fatalf("reserved generation stayed blocked by its own leftover peer: %v", err)
	}
	if n.ensures != before+1 {
		t.Fatal("the leftover peer was kept instead of being added fresh")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b2); err != nil || terminal {
		t.Fatal("the next lifetime was not registered")
	}
}
