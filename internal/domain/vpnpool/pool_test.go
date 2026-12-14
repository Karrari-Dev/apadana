package vpnpool

import (
	"net/netip"
	"testing"
)

func TestPoolsAreLargeAndDisjoint(t *testing.T) {
	all := append(Reserved(), CommonLAN()...)
	for i, a := range all {
		for j, b := range all {
			if i != j && a.Overlaps(b) {
				t.Fatalf("%s overlaps %s", a, b)
			}
		}
	}
	for _, p := range Reserved()[:6] {
		if p.Bits() != 16 || Mask(p) != "255.255.0.0" || Gateway(p).String() != p.Addr().Next().String() {
			t.Fatalf("pool %s", p)
		}
	}
	if LastClient(PanelL2TP).String() != "10.73.255.254" || FirstClient(PanelL2TP).String() != "10.73.0.2" {
		t.Fatal(LastClient(PanelL2TP), FirstClient(PanelL2TP))
	}
	if Mask(netip.MustParsePrefix("10.77.41.0/24")) != "255.255.255.0" {
		t.Fatal("mask /24")
	}
}

func TestHostIndexCoversTheWholeSixteen(t *testing.T) {
	for address, want := range map[string]uint32{"10.71.0.2": 2, "10.71.1.0": 256, "10.71.200.17": 200*256 + 17, "10.71.255.254": 65534} {
		if got, ok := HostIndex(address); !ok || got != want {
			t.Fatalf("%s -> %d %v", address, got, ok)
		}
	}
	for _, address := range []string{"10.71.0.0", "10.71.0.1", "10.71.255.255", "bad", "010.71.0.2"} {
		if _, ok := HostIndex(address); ok {
			t.Fatalf("%s accepted", address)
		}
	}
}
