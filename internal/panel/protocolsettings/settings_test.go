package protocolsettings

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPanelKeepsTheInstalledListeners(t *testing.T) {
	resetHeard()
	rows := Panel(false)
	if len(rows) != 4 || rows[0].Protocol != "openvpn" || !rows[0].CanEditTransport || rows[1].Protocol != "wireguard" || !rows[1].CanEditPort || rows[1].Port == nil || *rows[1].Port != 51820 {
		t.Fatal("list")
	}
	if !strings.Contains(rows[0].ConfigContent, "dev apovpn0\n") || !strings.Contains(rows[0].ConfigContent, "ping-restart 10\n") || !strings.Contains(rows[0].ConfigContent, "ca.crt") || !strings.Contains(rows[2].ConfigContent, "server-cert = ") || !strings.Contains(rows[2].ConfigContent, "tcp-port = 41143\n") || !strings.Contains(rows[2].ConfigContent, "device = apocs0\n") || !strings.Contains(rows[3].ConfigContent, "ip range = ") || !strings.Contains(rows[3].ConfigContent, "port = 1701\n") || rows[3].SecondaryConfigContent == nil || !strings.Contains(*rows[3].SecondaryConfigContent, "conn L2TP-PSK-NAT\n") || !strings.Contains(*rows[3].SecondaryConfigContent, "conn L2TP-PSK-noNAT\n") || !strings.Contains(rows[1].ConfigContent, "[Interface]\n") || !strings.Contains(rows[1].ConfigContent, "ListenPort = 51820\n") {
		t.Fatal("config file")
	}
	if rows[2].Label != "Cisco AnyConnect" || rows[2].PortUDP == nil || *rows[2].PortUDP != 41143 || rows[3].CanEditPort || !rows[3].CanEditIPsecPSK || len(rows[3].PortsReadonly) != 3 {
		t.Fatal("cards")
	}
	moved := 52000
	if _, err := PanelQuick("wireguard", Quick{Port: &moved}); !errors.Is(err, ErrFixed) {
		t.Fatal("move")
	}
	keep := 51820
	result, err := PanelQuick("wireguard", Quick{Port: &keep})
	if err != nil || result.Restarted || result.Settings.Port == nil || *result.Settings.Port != keep || result.Message != "Settings saved" {
		t.Fatalf("keep: %v", err)
	}
	if _, err = PanelQuick("openvpn", Quick{Port: pint(443)}); !errors.Is(err, ErrFixed) {
		t.Fatal("reserved")
	}
	if _, err = PanelQuick("anyconnect", Quick{Port: pint(443), PortUDP: pint(443)}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "reserved") {
		t.Fatal("cisco reserved")
	}
	if _, err = PanelQuick("openvpn", Quick{Transport: pstr("tcp")}); !errors.Is(err, ErrFixed) {
		t.Fatal("transport")
	}
	if _, err = PanelSave("wireguard", ConfigText{Content: "PrivateKey = hidden"}); !errors.Is(err, ErrFixed) {
		t.Fatal("rewrite")
	}
	saved, err := PanelSave("wireguard", ConfigText{Content: rows[1].ConfigContent, Restart: true})
	if err != nil || saved.Restarted || !strings.Contains(saved.Message, "could not be queued") {
		t.Fatal("save")
	}
	status, err := PanelOne("openvpn", true)
	if err != nil || status.ConfigContent != "" || status.AppliedTransport == nil || *status.AppliedTransport != "udp" || status.AppliedPort == nil || *status.AppliedPort != 41194 {
		t.Fatal("status")
	}
}

func TestNodePortChangeIsWhatTheAgentApplies(t *testing.T) {
	ep := Endpoint{
		Status: "active", Protocols: []string{"openvpn", "wireguard", "anyconnect", "l2tp"},
		OpenVPNPort: 41194, OpenVPNTransport: "udp", WireGuardPort: 51820, AnyConnectPort: 41143, AnyConnectUDPPort: 41143,
	}
	result, change, err := NodeQuick(ep, "wireguard", Quick{Port: pint(52000)})
	if err != nil || change.WireGuard == nil || *change.WireGuard != 52000 || result.Settings.Port == nil || *result.Settings.Port != 52000 || !strings.Contains(result.Message, "next check") {
		t.Fatal("change")
	}
	if _, change, err = NodeQuick(ep, "wireguard", Quick{Port: pint(443)}); err != nil || change.WireGuard == nil || *change.WireGuard != 443 {
		t.Fatal("443")
	}
	if _, _, err = NodeQuick(ep, "wireguard", Quick{Port: pint(41194)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("collision")
	}
	if _, _, err = NodeQuick(ep, "wireguard", Quick{Port: pint(1701)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("l2tp port")
	}
	tcp := "tcp"
	result, change, err = NodeQuick(ep, "openvpn", Quick{Transport: &tcp})
	if err != nil || change.Transport != "tcp" || result.Settings.Transport == nil || *result.Settings.Transport != "tcp" {
		t.Fatal("transport")
	}
	saved, change, err := NodeSave(ep, "anyconnect", ConfigText{Content: nodeAnyConnectText(41144, 41145)})
	if err != nil || change.AnyConnect == nil || *change.AnyConnect != 41144 || change.AnyConnectUDP == nil || *change.AnyConnectUDP != 41145 || saved.Settings.PortUDP == nil || *saved.Settings.PortUDP != 41145 {
		t.Fatal("config")
	}
	absent := Endpoint{Status: "offline", Protocols: []string{"wireguard"}, WireGuardPort: 51820}
	view, err := NodeOne(absent, "openvpn", false)
	if err != nil || view.Installed || view.ServiceStatus != "not_installed" {
		t.Fatal("missing")
	}
	if view, err = NodeOne(absent, "wireguard", false); err != nil || view.ServiceStatus != "inactive" {
		t.Fatal("offline")
	}
	if _, _, err = NodeQuick(absent, "openvpn", Quick{Port: pint(41194)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("not installed")
	}
}

func TestStatusPollDoesNotReturnTheSharedKey(t *testing.T) {
	sharedKey = func() (string, bool) { return "status-poll-secret", true }
	defer func() { sharedKey = nil }()
	full, err := PanelOne("l2tp", false)
	if err != nil || full.IPsecPSK == nil || *full.IPsecPSK != "status-poll-secret" || !full.IPsecPSKConfigured {
		t.Fatal("read")
	}
	status, err := PanelOne("l2tp", true)
	if err != nil || status.IPsecPSK != nil || status.ConfigContent != "" {
		t.Fatal("poll")
	}
	if _, err = PanelQuick("l2tp", Quick{IPsecPSK: pstr("status-poll-secret")}); err != nil {
		t.Fatal(err)
	}
	if _, err = PanelQuick("l2tp", Quick{IPsecPSK: pstr("another-key")}); !errors.Is(err, ErrFixed) {
		t.Fatal("replace")
	}
	if _, err = PanelQuick("l2tp", Quick{IPsecPSK: pstr("bad\"key")}); !errors.Is(err, ErrInvalid) {
		t.Fatal("quote")
	}
}

func TestPanelRewritesTheListenerFile(t *testing.T) {
	resetHeard()
	root := t.TempDir()
	previous := listenerDir
	listenerDir = root
	t.Cleanup(func() { listenerDir = previous })
	path := filepath.Join(root, "openvpn", "server.conf")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	original := "local 0.0.0.0\nport 41194\nproto udp\ndev apovpn0\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	moved := 41200
	result, err := PanelQuick("openvpn", Quick{Port: &moved, Transport: pstr("tcp")})
	if err != nil || !strings.Contains(result.Message, "listener file") {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), "port 41200\n") || !strings.Contains(string(body), "proto tcp\n") || !strings.Contains(string(body), "dev apovpn0\n") {
		t.Fatalf("file: %s", body)
	}
	view, err := PanelOne("openvpn", false)
	if err != nil || view.AppliedPort == nil || *view.AppliedPort != 41200 || view.AppliedTransport == nil || *view.AppliedTransport != "tcp" {
		t.Fatal("read back")
	}
	if _, err = PanelQuick("openvpn", Quick{Port: pint(443)}); err != nil {
		t.Fatal("443")
	}
	body, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), "port 443\n") {
		t.Fatalf("443 file: %s", body)
	}
}

func waitUntilRefreshIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !refreshIdle() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !refreshIdle() {
		t.Fatal("refresh still running")
	}
}

func TestPanelShowsTheLiveListenerFile(t *testing.T) {
	resetHeard()
	previous := Exchange
	file := "local 0.0.0.0\nport 41999\nproto udp\ndev apovpn0\nkeepalive 10 30\ncustom-line yes\n"
	Exchange = func(id string, _, _ int, _, body string) (string, error) {
		if id == "openvpn" && body == "" {
			return file, nil
		}
		return "", errors.New("offline")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
		resetHeard()
	})
	rows := Panel(false)
	if !strings.Contains(rows[0].ConfigContent, "custom-line yes") || rows[0].AppliedPort == nil || *rows[0].AppliedPort != 41999 {
		t.Fatal("template replaced the file")
	}
}

func TestNodeShowsTheStoredListenerFile(t *testing.T) {
	file := "local 0.0.0.0\nport 41194\nproto udp\ndev apnodeov0\nkeepalive 10 30\nverb 1\n"
	secondary := "config setup\nconn l2tp\n"
	rows := Node(Endpoint{
		Status: "active", Protocols: []string{"openvpn", "l2tp"}, OpenVPNPort: 41194, OpenVPNTransport: "udp",
		Files: map[string]string{"openvpn": file, "l2tp": "port = 1701\nlength bit = yes\n", "l2tp-ipsec": secondary},
	}, false)
	if !strings.Contains(rows[0].ConfigContent, "verb 1") || !strings.Contains(rows[0].ConfigContent, "keepalive 10 30") {
		t.Fatal("node file")
	}
	if rows[3].SecondaryConfigContent == nil || *rows[3].SecondaryConfigContent != secondary || rows[3].SecondaryConfigPath == nil || *rows[3].SecondaryConfigPath != "/var/lib/apadana/node/l2tp/ipsec.conf" || !strings.Contains(rows[3].ConfigContent, "length bit = yes") {
		t.Fatal("node secondary")
	}
}

func TestPanelShowsTheRememberedFileWithoutWaiting(t *testing.T) {
	resetHeard()
	previous := Exchange
	Exchange = func(string, int, int, string, string) (string, error) {
		return "", errors.New("offline")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
		resetHeard()
	})
	file := "local 0.0.0.0\nport 41194\nproto udp\ndev apovpn0\nkeepalive 10 30\n"
	remember("openvpn", file)
	started := time.Now()
	rows := Panel(false)
	if time.Since(started) > 150*time.Millisecond {
		t.Fatal("panel waited on the node")
	}
	if !strings.Contains(rows[0].ConfigContent, "keepalive 10 30") || rows[0].AppliedPort == nil || *rows[0].AppliedPort != 41194 {
		t.Fatal("short file")
	}
}

func TestPanelPortApplyStoresTheWrittenFile(t *testing.T) {
	resetHeard()
	previous := Exchange
	written := "local 0.0.0.0\nport 41210\nproto udp\ndev apovpn0\nkeepalive 10 30\n"
	Exchange = func(id string, port, _ int, transport, _ string) (string, error) {
		if id == "openvpn" && port == 41210 && transport == "udp" {
			return written, nil
		}
		return "", errors.New("offline")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
		resetHeard()
	})
	result, err := PanelQuick("openvpn", Quick{Port: pint(41210)})
	if err != nil || !strings.Contains(result.Settings.ConfigContent, "port 41210\n") || !strings.Contains(result.Settings.ConfigContent, "keepalive 10 30\n") {
		t.Fatalf("written file: %v %q", err, result.Settings.ConfigContent)
	}
	again, err := PanelOne("openvpn", false)
	if err != nil || again.ConfigContent != written || again.AppliedPort == nil || *again.AppliedPort != 41210 {
		t.Fatal("read back")
	}
}

func TestWireGuardPortAppliesWhenTheFileIsMissing(t *testing.T) {
	resetHeard()
	previous := Exchange
	var got int
	Exchange = func(id string, port, udp int, transport, body string) (string, error) {
		if id != "wireguard" || udp != 0 || transport != "" || body != "" {
			return "", errors.New("unexpected")
		}
		if port == 0 {
			return "[Interface]\nListenPort = 51820\n", nil
		}
		if port == 52000 {
			got = port
			return "[Interface]\nListenPort = 52000\n", nil
		}
		return "", errors.New("unexpected")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
		resetHeard()
	})
	moved := 52000
	result, err := PanelQuick("wireguard", Quick{Port: &moved})
	if err != nil || got != 52000 || strings.Contains(result.Message, "stay") || strings.Contains(result.Settings.ConfigContent, "PrivateKey") {
		t.Fatalf("apply: %v %q", err, result.Message)
	}
	Exchange = func(string, int, int, string, string) (string, error) {
		return "", errors.New("port is already in use")
	}
	busy := 52001
	if _, err = PanelQuick("wireguard", Quick{Port: &busy}); err == nil || err.Error() != "port is already in use" {
		t.Fatal("busy port")
	}
}

func TestWireGuardConfigKeepsAPeerLine(t *testing.T) {
	resetHeard()
	previous := Exchange
	content := "[Interface]\nListenPort = 51820\n\n[Peer]\nPublicKey = abc443def\nAllowedIPs = 10.9.0.2/32\n"
	var got string
	Exchange = func(id string, _, _ int, _, body string) (string, error) {
		if id == "wireguard" && strings.Contains(body, "abc443def") {
			got = body
			return content, nil
		}
		if body == "" || body == "restart" {
			return "[Interface]\nListenPort = 51820\n", nil
		}
		return "", errors.New("unexpected")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
		resetHeard()
	})
	result, err := PanelSave("wireguard", ConfigText{Content: content, Restart: true})
	if err != nil || !strings.Contains(got, "abc443def") || !result.Restarted || strings.Contains(result.Message, "could not be queued") || strings.Contains(result.Settings.ConfigContent, "PrivateKey") {
		t.Fatalf("config: %v %q", err, result.Message)
	}
}

func TestRestartReachesTheNode(t *testing.T) {
	resetHeard()
	previous := Exchange
	called := false
	live := "[Interface]\nListenPort = 51820\n\n[Peer]\nPublicKey = peerpub\nAllowedIPs = 10.9.0.2/32\n"
	Exchange = func(id string, port, udp int, _, body string) (string, error) {
		if id == "wireguard" && body == "restart" && port == 0 && udp == 0 {
			called = true
			return live, nil
		}
		if body == "" {
			return live, nil
		}
		return "", errors.New("unexpected")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
		resetHeard()
	})
	result, err := Restart("wireguard")
	if err != nil || !result.Restarted || !called || result.Message != "Service restart started" {
		t.Fatalf("restart: %v %q", err, result.Message)
	}
}

func TestSharedKeyIsSentToTheNode(t *testing.T) {
	previous := Exchange
	var got string
	key := "abcd1234"
	Exchange = func(id string, port, udp int, transport, body string) (string, error) {
		if id != "l2tp" || port != 0 || udp != 0 || transport != "" {
			return "", errors.New("unexpected")
		}
		if body == key {
			got = body
		}
		if body == key || body == "" || body == "secondary\n" {
			return "port = 1701\n", nil
		}
		return "", errors.New("unexpected")
	}
	t.Cleanup(func() {
		waitUntilRefreshIdle(t)
		Exchange = previous
	})
	if _, err := PanelQuick("l2tp", Quick{IPsecPSK: &key}); err != nil || got != key {
		t.Fatal("key was not sent")
	}
	if _, err := PanelQuick("l2tp", Quick{IPsecPSK: pstr("bad\"key")}); !errors.Is(err, ErrInvalid) {
		t.Fatal("quote")
	}
}
