package nodeagent

import (
	"strings"
	"testing"
)

func TestNodeOpenVPNServerConfigTransportCycle(t *testing.T) {
	udp := openVPNServerConfig(41194, "udp", "/var/lib/apadana/node/openvpn")
	if !strings.Contains(udp, "proto udp\n") || strings.Count(udp, "explicit-exit-notify") != 1 {
		t.Fatalf("udp: %q", udp)
	}
	tcp := openVPNServerConfig(41194, "tcp-server", "/var/lib/apadana/node/openvpn")
	if !strings.Contains(tcp, "proto tcp-server\n") || strings.Contains(tcp, "explicit-exit-notify") {
		t.Fatalf("tcp: %q", tcp)
	}
	back := openVPNServerConfig(41194, "udp", "/var/lib/apadana/node/openvpn")
	if back != udp {
		t.Fatal("udp after tcp differs")
	}
}
