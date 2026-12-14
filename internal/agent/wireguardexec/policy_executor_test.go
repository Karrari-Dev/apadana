package wireguardexec

import (
	"context"
	"errors"
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func TestManagedPolicyCannotBecomePeerOnlyReceipt(t *testing.T) {
	for _, finite := range []bool{false, true} {
		t.Run(map[bool]string{false: "unlimited_policy", true: "finite_policy"}[finite], func(t *testing.T) {
			r := newRig(t)
			c := intent(t, 1, 1, 1, "ensure")
			v1, err := wireguard.DecodePeerCommand(c)
			if err != nil {
				t.Fatal(err)
			}
			spec := wgpolicy.Spec{Version: wgpolicy.Version, UserID: "11111111-1111-4111-8111-111111111111", NodeID: node, ResourceID: resource, Generation: 1, Revision: 1, Lifetime: c.ID, MeterEpoch: "11111111-1111-4111-8111-111111111111", ConnectionMode: "strict", ExpiryMode: "none"}
			if finite {
				speed, volume := int64(128), int64(4096)
				spec.SpeedKbps = &speed
				spec.VolumeBytes = &volume
				spec.ExpiryMode = "fixed"
				spec.DeadlineUnix = 2000000000
			}
			policy, err := wgpolicy.New(spec)
			if err != nil {
				t.Fatal(err)
			}
			c.Payload = nil
			v2, err := wireguard.NewPeerCommandV2(c, v1.Peer, "peer", policy)
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.executor.ApplyAccounted(context.Background(), caller(), v2.Envelope, journal.CounterBinding{NodeID: node, UserID: spec.UserID, ResourceID: resource, Generation: 1, Lifetime: c.ID, Protocol: "wireguard"})
			if !errors.Is(err, ErrPolicyUnsupported) {
				t.Fatalf("V2 policy acknowledged by peer-only executor: %v", err)
			}
			if r.native.ensures != 0 || r.native.observes != 0 || r.secrets.calls != 0 || r.authority.released.Load() != 0 {
				t.Fatal("unsupported policy caused effects or acquired a misleading permission")
			}
			if _, err = r.executor.Apply(context.Background(), caller(), v1.Envelope); err != nil {
				t.Fatalf("rejected V2 left a reservation or coordinator fence: %v", err)
			}
		})
	}
}

func TestManagedConstructorRejectsUnverifiedAuthority(t *testing.T) {
	r := newRig(t)
	if _, err := NewManaged(context.Background(), node, r.store, r.resolver, r.native, &LocalAuthority{}, r.secrets, []PolicyInterface{{Interface: r.resolver.value, Directory: "/not-a-product-path"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero authority accepted: %v", err)
	}
}
