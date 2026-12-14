//go:build linux

package panelapi

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPanelUserWireGuardVolumeCloses(t *testing.T) {
	if os.Getenv("APADANA_WG_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel volume test needs root")
	}
	const username = "wgvol1"
	if !panelSafeName(username) || !panelBound("udp", 51820, "07") || panelBound("tcp", 443, "0A") {
		t.Fatal("the product listener was not ready")
	}
	if strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-panel"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-local-node"))) != "active" {
		t.Fatal("the panel roles were not active")
	}
	if bytes.Contains(panelQuiet("ip", "-4", "-o", "addr"), []byte("192.0.2.1/")) || bytes.Contains(panelQuiet("ip", "netns", "list"), []byte("apwgv1")) {
		t.Fatal("the proof network was not free")
	}
	cfg := panelSpeedConfig(t)
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	beforeAccounts := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	if panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") != "0" {
		t.Fatal("the test name was already used")
	}
	var created panelCreated
	removed := false
	t.Cleanup(func() {
		panelWGDown()
		if !removed {
			panelRemoveUser(t, cfg, token, username, created)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") == "0" && panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == beforeAccounts {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != beforeAccounts || panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") != "0" {
			t.Error("the temporary user stayed on the server")
		}
		if panelBound("tcp", 443, "0A") || panelBound("udp", 500, "07") || panelBound("udp", 4500, "07") {
			t.Error("a closed port was opened")
		}
		if bytes.Contains(panelQuiet("ip", "netns", "list"), []byte("apwgv1")) || bytes.Contains(panelQuiet("ip", "-o", "link"), []byte("apwgv1")) {
			t.Error("the proof network stayed up")
		}
	})
	created = panelCreateWireGuard(t, cfg, token, username)
	serverIP := panelDeviceIPv4(t, "apdwg0")
	private, clientIP, serverPublic, preshared := panelWireGuardMaterial(t, cfg, token, created.id)
	defer clear(private)
	defer clear(serverPublic)
	defer clear(preshared)
	clientPublic := panelWGPublic(t, private)
	defer clear(clientPublic)
	panelWGUp(t, private, clientIP, serverPublic, preshared, serverIP)
	if !panelWGWait(clientPublic, true) {
		t.Fatal("the tunnel did not come up")
	}
	if !panelWGSpeed(clientIP) {
		t.Fatal("the saved speed was not applied")
	}
	panelWGPing(serverIP)
	if !panelWGMoved(clientPublic) {
		t.Fatal("the tunnel did not carry traffic")
	}
	if status, volume := panelPatchVolume(t, cfg, token, created.id, private, []byte(`{"data_limit_bytes":1}`)); status != 202 || volume != "set" {
		t.Fatalf("the volume was not saved status=%d", status)
	}
	panelWGPing(serverIP)
	if !panelWGWait(clientPublic, false) || !panelWGClientUp() {
		t.Fatal("the volume did not end the live session")
	}
	if status, volume := panelPatchVolume(t, cfg, token, created.id, private, []byte(`{"data_limit_bytes":null}`)); status != 202 || volume != "cleared" {
		t.Fatalf("the volume was not cleared status=%d", status)
	}
	panelWGPing(serverIP)
	if !panelWGWait(clientPublic, true) {
		t.Fatal("the same tunnel did not return")
	}
	panelRemoveUser(t, cfg, token, username, created)
	removed = true
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && panelWGPresent(clientPublic) {
		time.Sleep(300 * time.Millisecond)
	}
	if panelWGPresent(clientPublic) {
		t.Fatal("the deleted peer stayed installed")
	}
}

func panelCreateWireGuard(t *testing.T, cfg Config, token []byte, username string) panelCreated {
	t.Helper()
	payload := []byte(`{"username":"` + username + `","wireguard_enabled":true,"openvpn_enabled":false,"anyconnect_enabled":false,"l2tp_ipsec_enabled":false,"node_ids":[1],"speed_limit_kbps":64,"is_active":true}`)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "POST", "/api/v1/users", payload, token)
		if status == 503 {
			clear(raw)
			time.Sleep(300 * time.Millisecond)
			continue
		}
		if status != 201 {
			clear(raw)
			t.Fatalf("the test user was not created status=%d", status)
		}
		var body struct {
			ID       int64 `json:"id"`
			Revision int64 `json:"revision"`
		}
		err := json.Unmarshal(raw, &body)
		clear(raw)
		if err != nil || body.ID < 1 || body.Revision < 1 {
			t.Fatal("the test user was not created")
		}
		return panelCreated{id: body.ID, revision: body.Revision}
	}
	t.Fatal("the test user was not created")
	return panelCreated{}
}

func panelWireGuardMaterial(t *testing.T, cfg Config, token []byte, id int64) ([]byte, string, []byte, []byte) {
	t.Helper()
	path := "/api/v1/users/" + strconv.FormatInt(id, 10) + "/wireguard/config?node_id=1"
	deadline := time.Now().Add(70 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "GET", path, nil, token)
		if status == 409 || status == 503 {
			clear(raw)
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if status != 200 {
			clear(raw)
			t.Fatalf("the client configuration was not ready status=%d", status)
		}
		var body struct {
			Content string `json:"content"`
		}
		err := json.Unmarshal(raw, &body)
		clear(raw)
		if err != nil || !strings.Contains(body.Content, "PrivateKey = ") {
			clear([]byte(body.Content))
			t.Fatal("the client configuration was not ready")
		}
		text := body.Content
		private := []byte(panelWGLine(text, "PrivateKey"))
		public := []byte(panelWGLine(text, "PublicKey"))
		preshared := []byte(panelWGLine(text, "PresharedKey"))
		address := panelWGLine(text, "Address")
		clear([]byte(text))
		ip, _, ok := strings.Cut(address, "/")
		if !ok || !panelWGKey(private) || !panelWGKey(public) || !panelWGKey(preshared) || !panelIPv4(ip) {
			clear(private)
			clear(public)
			clear(preshared)
			t.Fatal("the client configuration was not ready")
		}
		return private, ip, public, preshared
	}
	t.Fatal("the client configuration was not ready")
	return nil, "", nil, nil
}

func panelWGLine(text, key string) string {
	prefix := key + " = "
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return ""
}

func panelWGKey(raw []byte) bool {
	if len(raw) != 44 || raw[43] != '=' {
		return false
	}
	for i := 0; i < 43; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			continue
		}
		return false
	}
	return true
}

func panelIPv4(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != part {
			return false
		}
	}
	return true
}

func panelDeviceIPv4(t *testing.T, device string) string {
	t.Helper()
	for _, field := range strings.Fields(string(panelQuiet("ip", "-4", "-o", "addr", "show", "dev", device))) {
		ip, _, ok := strings.Cut(field, "/")
		if ok && panelIPv4(ip) {
			return ip
		}
	}
	t.Fatal("the tunnel device was not ready")
	return ""
}

func panelWGPublic(t *testing.T, private []byte) []byte {
	t.Helper()
	cmd := exec.Command("wg", "pubkey")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(append(append([]byte(nil), private...), '\n'))
	out, err := cmd.Output()
	if err != nil {
		clear(out)
		t.Fatal("the client key was not usable")
	}
	out = bytes.TrimSpace(out)
	if !panelWGKey(out) {
		clear(out)
		t.Fatal("the client key was not usable")
	}
	return out
}

func panelWGUp(t *testing.T, private []byte, clientIP string, serverPublic, preshared []byte, serverIP string) {
	t.Helper()
	if panelRun(t, "ip", "netns", "add", "apwgv1") != nil || panelRun(t, "ip", "link", "add", "apwgv1h", "type", "veth", "peer", "name", "apwgv1n") != nil {
		t.Fatal("the proof network did not start")
	}
	if panelRun(t, "ip", "link", "set", "apwgv1n", "netns", "apwgv1") != nil || panelRun(t, "ip", "addr", "add", "192.0.2.1/30", "dev", "apwgv1h") != nil || panelRun(t, "ip", "link", "set", "apwgv1h", "up") != nil {
		t.Fatal("the proof network did not start")
	}
	if panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "addr", "add", "192.0.2.2/30", "dev", "apwgv1n") != nil || panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "link", "set", "apwgv1n", "up") != nil || panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "link", "set", "lo", "up") != nil {
		t.Fatal("the proof network did not start")
	}
	if panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "link", "add", "apwgv1c", "type", "wireguard") != nil || panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "addr", "add", clientIP+"/32", "dev", "apwgv1c") != nil {
		t.Fatal("the proof tunnel did not start")
	}
	body := append([]byte("[Interface]\nPrivateKey = "), private...)
	body = append(body, "\n[Peer]\nPublicKey = "...)
	body = append(body, serverPublic...)
	body = append(body, "\nPresharedKey = "...)
	body = append(body, preshared...)
	body = append(body, "\nAllowedIPs = "...)
	body = append(body, serverIP...)
	body = append(body, "/32\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 5\n"...)
	const path = "/var/tmp/apadana-wg-proof.conf"
	if err := os.WriteFile(path, body, 0o600); err != nil {
		clear(body)
		t.Fatal("the proof tunnel did not start")
	}
	clear(body)
	err := panelRun(t, "ip", "netns", "exec", "apwgv1", "wg", "setconf", "apwgv1c", path)
	_ = os.Remove(path)
	if err != nil || panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "link", "set", "apwgv1c", "up") != nil {
		t.Fatal("the proof tunnel did not start")
	}
	_ = panelRun(t, "ip", "netns", "exec", "apwgv1", "ip", "route", "replace", serverIP+"/32", "dev", "apwgv1c")
}

func panelWGDown() {
	_ = os.Remove("/var/tmp/apadana-wg-proof.conf")
	_ = panelRun(nil, "ip", "netns", "del", "apwgv1")
	_ = panelRun(nil, "ip", "link", "del", "apwgv1h")
	_ = panelRun(nil, "ip", "link", "del", "apwgv1c")
}

func panelWGPing(serverIP string) {
	cmd := exec.Command("ip", "netns", "exec", "apwgv1", "ping", "-c", "12", "-s", "1000", "-W", "1", "-n", serverIP)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, _ := cmd.CombinedOutput()
	clear(out)
}

func panelWGClientUp() bool {
	out := panelQuiet("ip", "netns", "exec", "apwgv1", "ip", "-o", "link", "show", "dev", "apwgv1c")
	defer clear(out)
	return bytes.Contains(out, []byte("apwgv1c")) && bytes.Contains(out, []byte("UP"))
}

func panelWGWait(public []byte, want bool) bool {
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if panelWGPresent(public) == want && (!want || panelWGHandshake(public)) {
			time.Sleep(300 * time.Millisecond)
			if panelWGPresent(public) == want && (!want || panelWGHandshake(public)) {
				return true
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	return panelWGPresent(public) == want && (!want || panelWGHandshake(public))
}

func panelWGMoved(public []byte) bool {
	first := panelWGTransfer(public)
	panelWGPing(panelDeviceQuiet("apdwg0"))
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if panelWGTransfer(public) > first {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

func panelWGSpeed(ip string) bool {
	if !panelIPv4(ip) {
		return false
	}
	filter := panelQuiet("tc", "filter", "show", "dev", "apdwg0")
	class := panelQuiet("tc", "class", "show", "dev", "apdwg0")
	defer clear(filter)
	defer clear(class)
	classid := ""
	for _, block := range strings.Split(string(filter), "filter ") {
		if !panelHasIPv4(block, ip) {
			continue
		}
		for _, field := range strings.Fields(block) {
			if strings.HasPrefix(field, "1:") && len(field) > 2 {
				classid = field
			}
		}
	}
	if classid == "" {
		return false
	}
	for _, line := range strings.Split(string(class), "\n") {
		matched := false
		for _, field := range strings.Fields(line) {
			if field == classid {
				matched = true
			}
		}
		if matched && (strings.Contains(line, "64kbit") || strings.Contains(line, "64Kbit")) {
			return true
		}
	}
	return false
}

func panelHasIPv4(line, ip string) bool {
	for i := 0; i+len(ip) <= len(line); i++ {
		if line[i:i+len(ip)] != ip {
			continue
		}
		if i > 0 && line[i-1] >= '0' && line[i-1] <= '9' {
			continue
		}
		if end := i + len(ip); end < len(line) && line[end] >= '0' && line[end] <= '9' {
			continue
		}
		return true
	}
	return false
}

func panelWGPresent(public []byte) bool {
	for _, line := range strings.Split(string(panelQuiet("wg", "show", "apdwg0", "dump")), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[0] == string(public) {
			return true
		}
	}
	return false
}

func panelWGHandshake(public []byte) bool {
	for _, line := range strings.Split(string(panelQuiet("wg", "show", "apdwg0", "dump")), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[0] == string(public) {
			n, err := strconv.ParseInt(fields[4], 10, 64)
			return err == nil && n > 0
		}
	}
	return false
}

func panelWGTransfer(public []byte) int64 {
	for _, line := range strings.Split(string(panelQuiet("wg", "show", "apdwg0", "dump")), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[0] == string(public) {
			rx, err1 := strconv.ParseInt(fields[5], 10, 64)
			tx, err2 := strconv.ParseInt(fields[6], 10, 64)
			if err1 == nil && err2 == nil && rx >= 0 && tx >= 0 {
				return rx + tx
			}
		}
	}
	return 0
}

func panelDeviceQuiet(device string) string {
	for _, field := range strings.Fields(string(panelQuiet("ip", "-4", "-o", "addr", "show", "dev", device))) {
		ip, _, ok := strings.Cut(field, "/")
		if ok && panelIPv4(ip) {
			return ip
		}
	}
	return ""
}

func panelQuiet(name string, args ...string) []byte {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, _ := cmd.CombinedOutput()
	return out
}

func panelRun(t *testing.T, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	clear(out)
	if err != nil && t != nil {
		t.Helper()
	}
	return err
}
