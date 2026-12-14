package wgipc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeListenerReadsAndUpdatesTheOpenVPNFile(t *testing.T) {
	root := t.TempDir()
	previous := listenerRoot
	listenerRoot = root
	t.Cleanup(func() { listenerRoot = previous })
	path := filepath.Join(root, "openvpn", "server.conf")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	original := "local 0.0.0.0\nport 41194\nproto udp\ndev apovpn0\nkeepalive 10 30\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	text, err := serveListener("openvpn", 0, 0, "")
	if err != nil || !strings.Contains(text, "keepalive 10 30") {
		t.Fatal("read")
	}
	text, err = serveListener("openvpn", 41200, 0, "tcp")
	if err != nil || !strings.Contains(text, "port 41200\n") || !strings.Contains(text, "proto tcp\n") || !strings.Contains(text, "keepalive 10 30\n") {
		t.Fatalf("update: %v %s", err, text)
	}
	text, err = serveListener("openvpn", 443, 0, "udp")
	if err != nil || !strings.Contains(text, "port 443\n") {
		t.Fatal("443")
	}
	l2tp := filepath.Join(root, "l2tp", "xl2tpd.conf")
	if err = os.MkdirAll(filepath.Dir(l2tp), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(l2tp, []byte("[global]\nport = 1701\naccess control = no\n"), 0600); err != nil {
		t.Fatal(err)
	}
	text, err = serveListener("l2tp", 0, 0, "")
	if err != nil || !strings.Contains(text, "port = 1701\n") || !strings.Contains(text, "access control = no\n") {
		t.Fatal("l2tp read")
	}
	if _, err = serveListener("l2tp", 1702, 0, ""); err == nil {
		t.Fatal("l2tp port")
	}
}

func TestWireGuardPortAppliesWithoutAConfigFile(t *testing.T) {
	root := t.TempDir()
	previous := listenerRoot
	listenerRoot = root
	t.Cleanup(func() { listenerRoot = previous })
	text, err := serveListener("wireguard", 52000, 0, "")
	if err != nil || text != "[Interface]\nListenPort = 52000\n" || strings.Contains(text, "PrivateKey") {
		t.Fatalf("missing file: %v %q", err, text)
	}
	stored, err := os.ReadFile(filepath.Join(root, "wireguard", "wg0.conf"))
	if err != nil || string(stored) != text {
		t.Fatal("stored file")
	}
	secret := "[Interface]\nPrivateKey = hidden\nListenPort = 52000\nDNS = 1.1.1.1\n"
	text, err = serveListener("wireguard", 0, 0, secret)
	if err != nil || text != secret {
		t.Fatalf("file reply: %v %q", err, text)
	}
	stored, err = os.ReadFile(filepath.Join(root, "wireguard", "wg0.conf"))
	if err != nil || string(stored) != secret {
		t.Fatal("stored secret")
	}
	text, err = serveListener("wireguard", 0, 0, "")
	if err != nil || text != secret {
		t.Fatalf("read: %v %q", err, text)
	}
	text, err = serveListener("wireguard", 443, 0, "")
	if err != nil || !strings.Contains(text, "PrivateKey = hidden\n") || !strings.Contains(text, "ListenPort = 443\n") || !strings.Contains(text, "DNS = 1.1.1.1\n") {
		t.Fatalf("port: %v %q", err, text)
	}
}

func TestComposeWireGuardKeepsTheListener(t *testing.T) {
	stub := "[Interface]\nListenPort = 51820\n"
	full := composeWireGuard(stub, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN12", "192.0.2.8/16")
	if !strings.Contains(full, "PrivateKey = abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN12\n") || !strings.Contains(full, "Address = 192.0.2.8/16\n") || !strings.Contains(full, "ListenPort = 51820\n") || !strings.HasPrefix(full, "[Interface]\n") {
		t.Fatal("compose")
	}
	if composeWireGuard(full, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN12", "192.0.2.8/16") != full {
		t.Fatal("kept")
	}
	if parseIPv4CIDR("2: apdwg0 inet 192.0.2.8/16 brd 192.0.2.255 scope global") != "192.0.2.8/16" || parseIPv4CIDR("no address") != "" {
		t.Fatal("address")
	}
}

func TestRestartCallsTheHook(t *testing.T) {
	root := t.TempDir()
	previousRoot := listenerRoot
	previous := restartListener
	listenerRoot = root
	restartListener = func(id string) error {
		if id != "openvpn" {
			t.Fatalf("restart %s", id)
		}
		return nil
	}
	t.Cleanup(func() {
		listenerRoot = previousRoot
		restartListener = previous
	})
	path := filepath.Join(root, "openvpn", "server.conf")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("port 41194\nproto udp\ndev apovpn0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	text, err := serveListener("openvpn", 0, 0, "restart")
	if err != nil || !strings.Contains(text, "port 41194") {
		t.Fatalf("restart: %v %q", err, text)
	}
}

func TestAnyConnectPortStaysUntilThePortIsFree(t *testing.T) {
	root := t.TempDir()
	previousRoot := listenerRoot
	previous := reserveListener
	listenerRoot = root
	reserveListener = func(id string, port, udp int) error {
		if id == "anyconnect" && (port == 443 || udp == 443) {
			return ErrPortReserved
		}
		return nil
	}
	t.Cleanup(func() {
		listenerRoot = previousRoot
		reserveListener = previous
	})
	path := filepath.Join(root, "ocserv", "ocserv.conf")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	original := "tcp-port = 41143\nudp-port = 41143\nlisten-host = 0.0.0.0\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	text, err := serveListener("anyconnect", 4443, 4444, "")
	if err != nil || !strings.Contains(text, "tcp-port = 4443\n") || !strings.Contains(text, "udp-port = 4444\n") {
		t.Fatalf("update: %v %s", err, text)
	}
	if _, err = serveListener("anyconnect", 443, 443, ""); err != ErrPortReserved {
		t.Fatal("reserved port was written")
	}
	stored, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(stored), "tcp-port = 443\n") || !strings.Contains(string(stored), "tcp-port = 4443\n") {
		t.Fatal("a rejected port replaced the file")
	}
}

func TestSharedKeyIsStoredWithoutReturningIt(t *testing.T) {
	root := t.TempDir()
	previous := listenerRoot
	listenerRoot = root
	t.Cleanup(func() { listenerRoot = previous })
	const key = "panel-shared-key"
	text, err := serveListener("l2tp", 0, 0, key)
	if err != nil || strings.Contains(text, key) {
		t.Fatalf("reply: %v %q", err, text)
	}
	stored, err := os.ReadFile(filepath.Join(root, "l2tp", "ipsec.psk"))
	if err != nil || string(stored) != key {
		t.Fatal("psk file")
	}
	if _, err = serveListener("l2tp", 0, 0, "bad\"key"); err == nil {
		t.Fatal("quoted key")
	}
	if _, err = serveListener("l2tp", 0, 0, "abc"); err == nil {
		t.Fatal("short key")
	}
}

func TestHostServiceJournalAndRestartStayOnTheAllowlist(t *testing.T) {
	previousRead := readUnitJournal
	previousRun := runHost
	var got []string
	readUnitJournal = func(unit string) (string, error) {
		if unit != "apadana-panel" {
			t.Fatalf("unit %s", unit)
		}
		return "up\nBEGIN PRIVATE\nPrivateKey = secret\n", nil
	}
	runHost = func(name string, args ...string) error {
		got = append([]string{name}, args...)
		return nil
	}
	t.Cleanup(func() {
		readUnitJournal = previousRead
		runHost = previousRun
	})
	text, err := serveListener("panel", 0, 0, "journal\n")
	if err != nil || strings.Contains(text, "BEGIN") || strings.Contains(text, "PrivateKey") || !strings.Contains(text, "up") {
		t.Fatalf("journal %v %q", err, text)
	}
	if _, err = serveListener("network", 0, 0, "restart"); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[len(got)-1] != "apadana-network" {
		t.Fatalf("restart %v", got)
	}
	if _, err = serveListener("panel", 0, 0, "present\n"); err == nil {
		t.Fatal("panel accepted a listener body")
	}
	if _, err = serveListener("database", 0, 0, "restart"); err == nil {
		t.Fatal("unknown unit")
	}
}

func TestListenerReturnsTheWholeFileAndItsLog(t *testing.T) {
	root := t.TempDir()
	previous := listenerRoot
	listenerRoot = root
	t.Cleanup(func() { listenerRoot = previous })
	path := filepath.Join(root, "openvpn", "server.conf")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	body.WriteString("local 0.0.0.0\nport 41194\nproto udp\ndev apovpn0\n")
	for i := 0; i < 3000; i++ {
		body.WriteString("push \"route 10.0.0.0 255.255.255.0\"\n")
	}
	body.WriteString("custom-line yes\n")
	if err := os.WriteFile(path, []byte(body.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if text, err := serveListener("openvpn", 0, 0, "present\n"); err != nil || text != "yes" {
		t.Fatal("present")
	}
	first, err := serveListener("openvpn", 0, 0, "")
	if err != nil || !strings.HasPrefix(first, "\x1e") || !strings.Contains(first, "dev apovpn0\n") {
		t.Fatal("first slice")
	}
	var got strings.Builder
	part := first
	for n := 0; n < 40; n++ {
		line, rest, ok := strings.Cut(part, "\n")
		if !ok {
			t.Fatal("slice header")
		}
		got.WriteString(rest)
		mark := strings.TrimPrefix(line, "\x1e")
		if mark == "end" {
			break
		}
		part, err = serveListener("openvpn", 0, 0, "slice:"+mark+"\n")
		if err != nil {
			t.Fatal(err)
		}
	}
	if got.String() != body.String() || !strings.Contains(got.String(), "custom-line yes\n") {
		t.Fatal("file was cut")
	}
	logPath := filepath.Join(root, "openvpn", "service.log")
	if err = os.WriteFile(logPath, []byte("line one\nline two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	logText, err := serveListener("openvpn", 0, 0, "journal\n")
	if err != nil || logText != "line one\nline two" {
		t.Fatalf("log: %v %q", err, logText)
	}
	large := strings.Repeat("old line\n", 4000) + "fresh line\n"
	if err = os.WriteFile(logPath, []byte(large), 0600); err != nil {
		t.Fatal(err)
	}
	logText, err = serveListener("openvpn", 0, 0, "journal\n")
	if err != nil || !strings.Contains(logText, "fresh line") || len(logText) >= len(large) {
		t.Fatal("large log")
	}
	stored, err := os.ReadFile(filepath.Join(root, "l2tp", "ipsec.psk"))
	if err == nil && len(stored) > 0 {
		t.Fatal("a read changed the shared key")
	}
}
