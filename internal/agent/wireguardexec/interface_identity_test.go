package wireguardexec

import (
	"errors"
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestInterfaceIdentityValidatedSharedStamp(t *testing.T) {
	const node = "11111111-1111-4111-8111-111111111111"
	i := OwnedInterface{ID: "22222222-2222-4222-8222-222222222222", NamespaceID: "33333333-3333-4333-8333-333333333333", Native: wgnative.Interface{Name: "apdtwg0", Index: 7, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}
	got, err := InterfaceIdentity(node, i)
	if err != nil || got != identity(node, i) || got == ([32]byte{}) {
		t.Fatal("shared logical identity changed")
	}
	physical := i
	physical.Native.Index++
	if sum, err := InterfaceIdentity(node, physical); err != nil || sum != got {
		t.Fatal("physical epoch accidentally substituted for logical identity")
	}
	logical := i
	logical.NamespaceID = "44444444-4444-4444-8444-444444444444"
	if sum, err := InterfaceIdentity(node, logical); err != nil || sum == got {
		t.Fatal("logical ownership escaped identity")
	}
}

func TestWiderPoolKeepsTheRecordedStamp(t *testing.T) {
	const node = "11111111-1111-4111-8111-111111111111"
	recorded := OwnedInterface{ID: "22222222-2222-4222-8222-222222222222", NamespaceID: "33333333-3333-4333-8333-333333333333", Native: wgnative.Interface{Name: "apdtwg0", Index: 7, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}
	stamp, err := InterfaceIdentity(node, recorded)
	if err != nil {
		t.Fatal(err)
	}
	wide := recorded
	wide.Pool = netip.MustParsePrefix("10.41.0.0/16")
	wide.IdentityPool = recorded.Pool
	got, err := InterfaceIdentity(node, wide)
	if err != nil || got != stamp || identity(node, wide) != stamp {
		t.Fatal("widened pool changed the recorded stamp")
	}
	wide.IdentityPool = netip.MustParsePrefix("10.42.0.0/24")
	if _, err = InterfaceIdentity(node, wide); !errors.Is(err, ErrInvalid) {
		t.Fatal("foreign recorded pool")
	}
}

func TestInterfaceIdentityInvalidMetadataHasNoStamp(t *testing.T) {
	const node = "11111111-1111-4111-8111-111111111111"
	base := OwnedInterface{ID: "22222222-2222-4222-8222-222222222222", NamespaceID: "33333333-3333-4333-8333-333333333333", Native: wgnative.Interface{Name: "apdtwg0", Index: 7, PublicKey: [32]byte{17}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}
	for _, name := range []string{"node", "interface", "namespace", "name", "index", "public-key", "pool", "server"} {
		t.Run(name, func(t *testing.T) {
			i, n := base, node
			switch name {
			case "node":
				n = "bad"
			case "interface":
				i.ID = ""
			case "namespace":
				i.NamespaceID = ""
			case "name":
				i.Native.Name = ""
			case "index":
				i.Native.Index = 0
			case "public-key":
				i.Native.PublicKey = [32]byte{}
			case "pool":
				i.Pool = netip.Prefix{}
			case "server":
				i.ServerAddress = netip.MustParseAddr("10.42.0.1")
			}
			if stamp, err := InterfaceIdentity(n, i); !errors.Is(err, ErrInvalid) || stamp != ([32]byte{}) {
				t.Fatal("invalid ownership metadata produced stamp")
			}
		})
	}
}
