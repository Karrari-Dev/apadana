package wgservice

import (
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/clientprofile"
)

func TestStoredConfigSelectJoinsUserLocationsForNodeName(t *testing.T) {
	if strings.Contains(storedConfigSelect, "n.name") {
		t.Fatalf("storedConfigSelect must not reference nonexistent remote_nodes.name: %s", storedConfigSelect)
	}
	if !strings.Contains(storedConfigSelect, "JOIN user_locations l ON l.id=n.id") {
		t.Fatalf("storedConfigSelect must join user_locations: %s", storedConfigSelect)
	}
	if !strings.Contains(storedConfigSelect, "COALESCE(l.name,'')") {
		t.Fatalf("storedConfigSelect must select user_locations.name: %s", storedConfigSelect)
	}
}

func TestRemoteNodeCustomConfigFilenames(t *testing.T) {
	if got := clientprofile.RenderOpenVPN("Apadana-{node}-{username}", "exptest_01", "test-node-1"); got != "Apadana-test-node-1-exptest_01.ovpn" {
		t.Fatalf("RenderOpenVPN remote = %q, want %q", got, "Apadana-test-node-1-exptest_01.ovpn")
	}
	if got := clientprofile.RenderWireGuard("Apadana-{node}-{username}", "ali", "test-node-1", 1, 1); got != "Apadana-test-node-1-ali.conf" {
		t.Fatalf("RenderWireGuard remote single = %q, want %q", got, "Apadana-test-node-1-ali.conf")
	}
	if got := clientprofile.RenderWireGuard("Apadana-{node}-{username}", "exptest_01", "test-node-1", 1, 1); got != "Apadana-test-node-1-exptest.conf" {
		t.Fatalf("RenderWireGuard remote capped = %q, want %q", got, "Apadana-test-node-1-exptest.conf")
	}
	if got := clientprofile.RenderWireGuard("Apadana-{node}-{username}", "ali", "test-node-1", 2, 3); got != "Apadana-test-node-1-ali-2.conf" {
		t.Fatalf("RenderWireGuard remote multi = %q, want %q", got, "Apadana-test-node-1-ali-2.conf")
	}
}
