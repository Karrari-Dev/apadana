package wgservice

import (
	"errors"
	"strings"
	"testing"
)

func TestClientEndpointStampsTheLiveListener(t *testing.T) {
	previousHost, previousListener := ExportHost, ExportListener
	t.Cleanup(func() {
		ExportHost = previousHost
		ExportListener = previousListener
	})
	ExportHost = func() string { return "vpn.example.test" }
	ExportListener = func(protocol string) (string, bool) {
		switch protocol {
		case "openvpn":
			return "port 5559\nproto tcp\ndev apovpn0\n", true
		case "wireguard":
			return "[Interface]\nListenPort = 5182\n", true
		case "anyconnect":
			return "tcp-port = 4443\nudp-port = 4444\n", true
		default:
			return "", false
		}
	}
	openvpnIn := "client\ndev tun\nproto udp\nremote 203.0.113.8 41194\nremote-cert-tls server\n<ca>\nKEEP-CERTIFICATE\n</ca>\n<key>\nKEEP-PRIVATE-KEY\n</key>\n"
	openvpnOut, err := applyLocalOpenVPN(openvpnIn)
	if err != nil || !strings.Contains(openvpnOut, "remote vpn.example.test 5559\n") || !strings.Contains(openvpnOut, "proto tcp\n") || !strings.Contains(openvpnOut, "remote-cert-tls server\n") || !strings.Contains(openvpnOut, "KEEP-CERTIFICATE") || !strings.Contains(openvpnOut, "KEEP-PRIVATE-KEY") || strings.Contains(openvpnOut, "41194") {
		t.Fatal("openvpn download did not take the live address, port, and transport")
	}
	wireguard, err := applyLocalWireGuard(ExportResult{Content: "[Interface]\nPrivateKey = KEEP-CLIENT-KEY\nAddress = 10.77.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = KEEP-SERVER-KEY\nPresharedKey = KEEP-SHARED-KEY\nEndpoint = 203.0.113.8:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n", QRPayload: "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n"})
	if err != nil || !strings.Contains(wireguard.Content, "Endpoint = vpn.example.test:5182\n") || !strings.Contains(wireguard.QRPayload, "Endpoint = vpn.example.test:5182\n") || !strings.Contains(wireguard.Content, "PrivateKey = KEEP-CLIENT-KEY\n") || !strings.Contains(wireguard.Content, "PresharedKey = KEEP-SHARED-KEY\n") || !strings.Contains(wireguard.Content, "DNS = 1.1.1.1\n") || !strings.Contains(wireguard.Content, "Address = 10.77.0.2/32\n") || strings.Contains(wireguard.Content, "51820") {
		t.Fatal("wireguard download did not take the live endpoint")
	}
	anyconnect, server, err := applyLocalAnyConnect("host 203.0.113.8\nport 41143\nusername panel-user\npassword-file auth.txt\n", "203.0.113.8:41143")
	if err != nil || anyconnect != "host vpn.example.test\nport 4443\nusername panel-user\npassword-file auth.txt\n" || server != "vpn.example.test:4443" {
		t.Fatal("anyconnect download did not take the live tcp port")
	}
	equals, server, err := stampAnyConnect("host = 203.0.113.8\nport = 41143\nusername = panel-user\n", "node.example.test", 4443)
	if err != nil || equals != "host = node.example.test\nport = 4443\nusername = panel-user\n" || server != "node.example.test:4443" {
		t.Fatal("anyconnect equals form was not stamped")
	}
	l2tp, server, err := applyLocalL2TP("server 203.0.113.8\nusername panel-user\n", "203.0.113.8")
	if err != nil || l2tp != "server vpn.example.test\nusername panel-user\n" || server != "vpn.example.test" || strings.Contains(l2tp, "port ") {
		t.Fatal("l2tp download did not take the server address")
	}
	equalsL2TP, err := stampL2TP("server = 203.0.113.8\nusername = panel-user\n", "node.example.test")
	if err != nil || equalsL2TP != "server = node.example.test\nusername = panel-user\n" {
		t.Fatal("l2tp equals form was not stamped")
	}
}

func TestClientEndpointKeepsTheFileWhenTheListenerIsUnwired(t *testing.T) {
	previousHost, previousListener := ExportHost, ExportListener
	t.Cleanup(func() {
		ExportHost = previousHost
		ExportListener = previousListener
	})
	ExportHost = nil
	ExportListener = nil
	content := "proto udp\nremote 203.0.113.8 41194\n"
	out, err := applyLocalOpenVPN(content)
	if err != nil || out != content {
		t.Fatal("an unwired listener changed the openvpn file")
	}
	wireguard, err := applyLocalWireGuard(ExportResult{Content: "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n"})
	if err != nil || wireguard.Content != "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n" {
		t.Fatal("an unwired listener changed the wireguard file")
	}
}

func TestClientEndpointRefusesAMissingListener(t *testing.T) {
	previous := ExportListener
	t.Cleanup(func() { ExportListener = previous })
	ExportListener = func(string) (string, bool) { return "", false }
	if _, err := applyLocalOpenVPN("proto udp\nremote 203.0.113.8 41194\n"); !errors.Is(err, ErrNotReady) {
		t.Fatal("a missing listener still produced an openvpn file")
	}
	if _, err := applyLocalWireGuard(ExportResult{Content: "Endpoint = 203.0.113.8:51820\n"}); !errors.Is(err, ErrNotReady) {
		t.Fatal("a missing listener still produced a wireguard file")
	}
	if _, _, err := applyLocalAnyConnect("host 203.0.113.8\nport 41143\n", "203.0.113.8:41143"); !errors.Is(err, ErrNotReady) {
		t.Fatal("a missing listener still produced an anyconnect file")
	}
}

func TestClientEndpointStampsARemoteNodeWithoutThePanelAddress(t *testing.T) {
	previous := ExportHost
	t.Cleanup(func() { ExportHost = previous })
	ExportHost = func() string { return "panel.example.test" }
	row := storedConfig{content: "client\nproto udp\nremote 203.0.113.8 41194\nremote-cert-tls server\n<key>\nKEEP-PRIVATE-KEY\n</key>\n", address: "node.example.test", openvpnPort: 1194, openvpnTransport: "tcp"}
	out, err := applyRemoteOpenVPN(row)
	if err != nil || !strings.Contains(out, "remote node.example.test 1194\n") || !strings.Contains(out, "proto tcp\n") || strings.Contains(out, "panel.example.test") || !strings.Contains(out, "KEEP-PRIVATE-KEY") {
		t.Fatal("remote openvpn used the panel address")
	}
	kept, err := applyRemoteOpenVPN(storedConfig{content: row.content, address: "node.example.test:2194", openvpnPort: 0, openvpnTransport: ""})
	if err != nil || !strings.Contains(kept, "remote node.example.test 41194\n") || !strings.Contains(kept, "proto udp\n") {
		t.Fatal("an empty remote port did not keep the port already in the file")
	}
	wireguard, err := applyRemoteWireGuard(ExportResult{Content: "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n", QRPayload: "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n", Profiles: []ExportProfile{{Content: "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n", QRPayload: "Endpoint = 203.0.113.8:51820\nPrivateKey = KEEP-CLIENT-KEY\n"}}}, "node.example.test", 5182)
	if err != nil || !strings.Contains(wireguard.Content, "Endpoint = node.example.test:5182\n") || !strings.Contains(wireguard.Profiles[0].QRPayload, "Endpoint = node.example.test:5182\n") || strings.Contains(wireguard.Content, "panel.example.test") || !strings.Contains(wireguard.Content, "PrivateKey = KEEP-CLIENT-KEY\n") {
		t.Fatal("remote wireguard used the panel address")
	}
	file, server, err := applyRemoteAnyConnect("host = 203.0.113.8\nport = 41143\nusername = panel-user\n", "node.example.test", 4443)
	if err != nil || file != "host = node.example.test\nport = 4443\nusername = panel-user\n" || server != "node.example.test:4443" {
		t.Fatal("remote anyconnect used the panel address")
	}
	l2tp, server, err := applyRemoteL2TP("server = 203.0.113.8\nusername = panel-user\n", "node.example.test")
	if err != nil || l2tp != "server = node.example.test\nusername = panel-user\n" || server != "node.example.test" {
		t.Fatal("remote l2tp used the panel address")
	}
	if _, err = applyRemoteOpenVPN(storedConfig{content: row.content, address: "bad host", openvpnPort: 1194, openvpnTransport: "udp"}); !errors.Is(err, ErrNotReady) {
		t.Fatal("a remote address with a space was accepted")
	}
}

func TestOpenVPNDownloadAnnouncesItsExitOnlyOverUDP(t *testing.T) {
	stored := "client\ndev tun\nproto udp\nremote 203.0.113.8 41194\nverb 3\n<key>\nKEEP-PRIVATE-KEY\n</key>\n"
	udp, err := applyRemoteOpenVPN(storedConfig{content: stored, address: "node.example.test", openvpnPort: 1194, openvpnTransport: "udp"})
	if err != nil || !strings.Contains(udp, "proto udp\nexplicit-exit-notify 1\nremote node.example.test 1194\n") || strings.Count(udp, "explicit-exit-notify") != 1 || !strings.Contains(udp, "KEEP-PRIVATE-KEY") {
		t.Fatalf("a stored udp file did not gain explicit-exit-notify: %q", udp)
	}
	again, err := applyRemoteOpenVPN(storedConfig{content: udp, address: "node.example.test", openvpnPort: 1194, openvpnTransport: "udp"})
	if err != nil || again != udp {
		t.Fatal("a file that already announces its exit was changed")
	}
	tcp, err := applyRemoteOpenVPN(storedConfig{content: udp, address: "node.example.test", openvpnPort: 1194, openvpnTransport: "tcp"})
	if err != nil || !strings.Contains(tcp, "proto tcp\n") || strings.Contains(tcp, "explicit-exit-notify") {
		t.Fatalf("a tcp file kept explicit-exit-notify: %q", tcp)
	}
	unknown, err := applyRemoteOpenVPN(storedConfig{content: stored, address: "node.example.test", openvpnPort: 1194})
	if err != nil || !strings.Contains(unknown, "proto udp\nexplicit-exit-notify 1\n") {
		t.Fatal("a udp file with no stored transport did not gain explicit-exit-notify")
	}
	crlf, err := applyRemoteOpenVPN(storedConfig{content: strings.ReplaceAll(stored, "\n", "\r\n"), address: "node.example.test", openvpnPort: 1194, openvpnTransport: "udp"})
	if err != nil || !strings.Contains(crlf, "proto udp\r\nexplicit-exit-notify 1\r\n") {
		t.Fatal("a crlf file lost its line endings")
	}
}
