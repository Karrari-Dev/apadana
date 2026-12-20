package nodesvc

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestNextNodePoolSkipsUsedAndReservedBooks(t *testing.T) {
	got, err := NextNodePool(nil)
	if err != nil || got.String() != "10.80.0.0/16" {
		t.Fatalf("first book: %v %s", err, got)
	}
	got, err = NextNodePool([]netip.Prefix{netip.MustParsePrefix("10.80.1.0/24")})
	if err != nil || got.String() != "10.81.0.0/16" {
		t.Fatalf("overlap: %v %s", err, got)
	}
	used := make([]netip.Prefix, 0, 256)
	for second := 80; second <= 255; second++ {
		used = append(used, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", second)))
	}
	got, err = NextNodePool(used)
	if err != nil || got.String() != "10.2.0.0/16" {
		t.Fatalf("common LAN books: %v %s", err, got)
	}
	blocked := append(vpnpool.Reserved(), vpnpool.CommonLAN()...)
	for {
		got, err = NextNodePool(used)
		if err != nil {
			break
		}
		for _, item := range blocked {
			if got.Overlaps(item) {
				t.Fatalf("%s overlaps %s", got, item)
			}
		}
		used = append(used, got)
	}
	if err != ErrConflict || len(used) != 243 {
		t.Fatal(err, len(used))
	}
}

func TestManualCommandCarriesTheNodePool(t *testing.T) {
	got := ManualCommand("https://panel.example", []string{"wireguard"}, "udp", 41194, 0, 51820, 41143, 41143, "10.81.0.0/16", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if !strings.Contains(got, "--panel 'https://panel.example:8000'") {
		t.Fatal("manual command did not use the fixed node port")
	}
	if !strings.Contains(got, "--wireguard-pool '10.81.0.0/16'") {
		t.Fatal("install command has no separate book")
	}
	if !strings.HasPrefix(got, "export APADANA_ENROLL_TOKEN=") || !strings.Contains(got, "&& chmod 0700 ./apadana-agent && ./apadana-agent install") {
		t.Fatal("manual command does not keep the enrollment value for the installer")
	}
}
