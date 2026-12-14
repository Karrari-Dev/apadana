package sessioncount

import (
	"strings"
	"testing"
)

func TestExtraShellCountsTheOtherProtocols(t *testing.T) {
	openvpn := ExtraShell("openvpn")
	if strings.Contains(openvpn, "kill") || strings.Contains(openvpn, "/var/lib/apadana/openvpn/live/") || !strings.Contains(openvpn, "/var/lib/apadana/ocserv/live/") || !strings.Contains(openvpn, "/var/lib/apadana/l2tp/live/") || !strings.Contains(openvpn, "/var/lib/apadana/wireguard/live/") || !strings.Contains(openvpn, "/var/lib/apadana/wireguard/session/elsewhere/") || strings.Contains(openvpn, "/var/lib/apadana/api/wg-session/elsewhere/") {
		t.Fatal("openvpn did not count only the other protocols")
	}
	cisco := ExtraShell("ocserv")
	if !strings.Contains(cisco, "/var/lib/apadana/openvpn/names") || !strings.Contains(cisco, "/var/lib/apadana/l2tp/live/") || strings.Contains(cisco, "/var/lib/apadana/ocserv/live/") {
		t.Fatal("cisco did not count only the other protocols")
	}
	l2tp := ExtraShell("l2tp")
	if !strings.Contains(l2tp, "/var/lib/apadana/openvpn/names") || !strings.Contains(l2tp, "/var/lib/apadana/ocserv/live/") || strings.Contains(l2tp, "/var/lib/apadana/l2tp/live/") {
		t.Fatal("l2tp did not count only the other protocols")
	}
}
