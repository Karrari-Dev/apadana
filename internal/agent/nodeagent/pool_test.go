package nodeagent

import (
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/protocols/wireguard"
)

func TestClientAddressUsesItsOwnBook(t *testing.T) {
	pool := netip.MustParsePrefix("10.80.0.0/16")
	first, err := nextClientAddress(pool, nil)
	if err != nil || first.String() != "10.80.0.2" {
		t.Fatalf("first seat: %v %s", err, first)
	}
	next, err := nextClientAddress(pool, map[string]bool{first.String(): true})
	if err != nil || next.String() != "10.80.0.3" {
		t.Fatalf("next seat: %v %s", err, next)
	}
	if lastIPv4(pool).String() != "10.80.255.255" {
		t.Fatal(lastIPv4(pool))
	}
	used := map[string]bool{}
	addr := first
	for i := 0; i < wireguard.MaxPeersPerInterface; i++ {
		used[addr.String()] = true
		addr = addr.Next()
	}
	if _, err = nextClientAddress(pool, used); err == nil {
		t.Fatal("the book kept handing out seats")
	}
	if _, err = parseNodePool("10.80.0.0/24"); err == nil {
		t.Fatal("a small book was accepted")
	}
}
