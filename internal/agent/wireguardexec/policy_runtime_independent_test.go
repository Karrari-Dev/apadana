//go:build linux

package wireguardexec

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func TestPolicyRuntimeIndependentNegativeGuard(t *testing.T) {
	for _, a := range []*LocalAuthority{nil, {}} {
		if a.negativeGuard()(context.Background()) == nil {
			t.Fatal("zero negative guard")
		}
	}
	f := newAuthenticatedDataFixture(t)
	g := f.a.negativeGuard()
	if g(context.Background()) != nil {
		t.Fatal("live ROOT cannot close owned gate")
	}
	_ = f.s.Close()
	if g(context.Background()) != nil {
		t.Fatal("API EOF prevented ROOT closure")
	}
	_ = f.a.Close()
	if g(context.Background()) == nil {
		t.Fatal("closed role retained effect")
	}
}

func independentPolicyReservation(t *testing.T, f *authenticatedDataFixture) (OwnedInterface, wireguard.DecodedCommand, journal.CounterBinding) {
	t.Helper()
	iface := OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: wgnative.Interface{Name: "apdNoSuchTest", Index: 999999, PublicKey: [32]byte{5}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}
	header := intent(t, 1, 1, 1, "ensure")
	v1, e := wireguard.DecodePeerCommand(header)
	if e != nil {
		t.Fatal("synthetic command unavailable")
	}
	b := journal.CounterBinding{Lifetime: header.ID, NodeID: node, UserID: "11111111-1111-4111-8111-111111111111", ResourceID: resource, Generation: 1, Protocol: "wireguard"}
	p, e := wgpolicy.New(wgpolicy.Spec{Version: 1, NodeID: node, UserID: b.UserID, ResourceID: resource, Generation: 1, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: b.UserID, ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1})
	if e != nil {
		t.Fatal("synthetic policy unavailable")
	}
	header.Payload = nil
	d, e := wireguard.NewPeerCommandV2(header, v1.Peer, "peer", p)
	if e != nil {
		t.Fatal("closed V2 command unavailable")
	}
	if _, e := f.store.ReservePeer(context.Background(), d.Envelope, identity(node, iface)); e != nil {
		t.Fatal("exact pending owner unavailable")
	}
	return iface, d, b
}

func TestPolicyRuntimeIndependentPendingReservedStopsBeforeDataAndKernel(t *testing.T) {
	f := newAuthenticatedDataFixture(t)
	iface, _, _ := independentPolicyReservation(t, f)
	if rows, e := f.store.PolicyTargets(context.Background(), iface.ID); e != nil || len(rows) != 0 {
		t.Fatal("a pending reservation was admitted or closed the interface for every peer")
	}
}

func TestPolicyRuntimeIndependentFinalReadStartsFirstUseBeforeSampler(t *testing.T) {
	for _, mode := range []string{"trusted-final-read", "unsafe-clock"} {
		t.Run(mode, func(t *testing.T) {
			f := newAuthenticatedDataFixture(t)
			iface, d, b := independentPolicyReservation(t, f)
			ctx := context.Background()
			stamp := identity(node, iface)
			if f.store.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}) != nil || f.store.BindCounterCommand(ctx, d.Envelope, stamp, b) != nil {
				t.Fatal("pending original lifetime unavailable")
			}
			if _, e := f.store.RegisterPolicy(ctx, d.Envelope, stamp, b, d.Policy); e != nil {
				t.Fatal("pending first-use policy unavailable")
			}
			header := d.Envelope
			header.ID, header.Revision, header.Operation, header.Payload = "81818181-8181-4181-8181-818181818181", 2, "remove", nil
			peer := d.Peer
			peer.PresharedKeyRef = nil
			remove, e := wireguard.NewPeerCommandV2(header, peer, "peer", d.Policy)
			if e != nil {
				t.Fatal("closed remove command unavailable")
			}
			if _, e := f.store.ReservePeer(ctx, remove.Envelope, stamp); e != nil {
				t.Fatal("pending remove unavailable")
			}

			n := &accountedNative{values: []wgnative.PeerCounters{{PublicKey: peer.PublicKey, ReceiveBytes: 11, TransmitBytes: 17}}}
			ex := &Executor{journal: f.store, native: n, policy: &policyRuntime{authority: f.a}}
			if mode == "unsafe-clock" {
				f.clockMu.Lock()
				f.clockErr = errors.New("synthetic clock outage")
				f.clockMu.Unlock()
			}
			e = ex.accountedPrepare(ctx, remove.Envelope, stamp, b, iface.Native, peer.PublicKey, true)
			state, stateErr := f.store.ReadPolicy(ctx, resource, 1)
			total, totalErr := f.store.ReadObservedTotal(ctx, b.UserID, b.UserID)
			if stateErr != nil || totalErr != nil || n.reads != 1 {
				t.Fatal("final-read fixture lost actual journal metadata")
			}
			if mode == "unsafe-clock" {
				if !errors.Is(e, ErrDenied) || state.FirstObservedUnix != 0 || total.UploadBytes != 0 || total.DownloadBytes != 0 {
					t.Fatal("unsafe final read invented a clock or success")
				}
			} else {
				now, _ := f.readClock()
				if e != nil || state.FirstObservedUnix != now.Unix() || state.EffectiveDeadlineUnix != now.Unix()+86400 || total.UploadBytes != 11 || total.DownloadBytes != 17 {
					t.Fatal("remove before first sampler lost first-use time or observed bytes")
				}
			}
			view, e := f.store.LookupPeer(ctx, remove.Envelope, stamp)
			if e != nil || view.Reservation == nil || view.Reservation.Receipt != nil {
				t.Fatal("final accounting read fabricated a removal receipt")
			}
		})
	}
}

func TestPolicyRuntimeQuiesceRemoveOfGenerationWithoutPolicy(t *testing.T) {
	f := newAuthenticatedDataFixture(t)
	iface := OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: wgnative.Interface{Name: "apdNoSuchTest", Index: 999999, PublicKey: [32]byte{5}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}
	d, e := wireguard.DecodePeerCommand(intent(t, 2, 2, 1, "remove"))
	if e != nil {
		t.Fatal("synthetic remove unavailable")
	}
	p := &policyRuntime{authority: f.a, journal: f.store, interfaces: map[string]*policyInterface{iface.ID: {owned: iface}}}
	for _, remove := range []bool{false, true} {
		if e := p.quiesce(context.Background(), iface, d, nil, remove); e != nil {
			t.Fatal("remove of a generation that never applied a policy failed", e)
		}
	}
}
