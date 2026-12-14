package nodeagent

import (
	"strings"
	"testing"
)

func TestNodeWireGuardConfigMatchesPythonExport(t *testing.T) {
	cfg := Config{WireGuardPort: 51821}
	peer := wirePeer{User: "alice", Private: "cHJpdmF0ZS1rZXktZm9yLXRlc3Qtb25seS0wMDAwMDA=", Public: "x", Address: "10.66.0.2"}
	got := wireGuardConfig(cfg, peer, "c2VydmVyLWtleS1mb3ItdGVzdC1vbmx5LTAwMDAwMDA=", "203.0.113.7", 0).Content
	want := "[Interface]\nPrivateKey = cHJpdmF0ZS1rZXktZm9yLXRlc3Qtb25seS0wMDAwMDA=\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1, 8.8.8.8\n\n[Peer]\nPublicKey = c2VydmVyLWtleS1mb3ItdGVzdC1vbmx5LTAwMDAwMDA=\nEndpoint = 203.0.113.7:51821\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 10\n"
	if got != want {
		t.Fatalf("node WireGuard config differs from the Python export:\n%s", got)
	}
	if strings.Contains(got, "PresharedKey") {
		t.Fatal("a node config carries a preshared key the node peer does not have")
	}
}
