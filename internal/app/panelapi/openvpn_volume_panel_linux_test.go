//go:build linux

package panelapi

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPanelUserOpenVPNVolumeCloses(t *testing.T) {
	if os.Getenv("APADANA_OVPN_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel volume test needs root")
	}
	if _, err := exec.LookPath("openvpn"); err != nil {
		t.Fatal("openvpn client was not installed")
	}
	const username = "ovpnvol1"
	if !panelSafeName(username) || !panelBound("udp", 41194, "07") || panelBound("tcp", 443, "0A") {
		t.Fatal("the product listener was not ready")
	}
	if strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-panel"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-local-node"))) != "active" {
		t.Fatal("the panel roles were not active")
	}
	if bytes.Contains(panelQuiet("ip", "-4", "-o", "addr"), []byte("192.0.2.9/")) || bytes.Contains(panelQuiet("ip", "netns", "list"), []byte("apov1")) {
		t.Fatal("the proof network was not free")
	}
	if panelFileSize("/var/lib/apadana/openvpn/passwords") != 0 {
		t.Fatal("the listener was not empty")
	}
	cfg := panelSpeedConfig(t)
	if panelSQL(t, cfg, "SELECT count(*) FROM openvpn_accounts") != "0" {
		t.Fatal("the listener was not empty")
	}
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	beforeAccounts := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	if panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") != "0" {
		t.Fatal("the test name was already used")
	}
	var created panelCreated
	var client *exec.Cmd
	var login []byte
	removed := false
	t.Cleanup(func() {
		panelOVPNStop(client)
		clear(login)
		panelOVPNDown()
		if !removed {
			panelRemoveUser(t, cfg, token, username, created)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if panelFileSize("/var/lib/apadana/openvpn/passwords") == 0 && panelSQL(t, cfg, "SELECT count(*) FROM openvpn_accounts") == "0" && panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") == "0" && panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == beforeAccounts {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if panelFileSize("/var/lib/apadana/openvpn/passwords") != 0 || panelSQL(t, cfg, "SELECT count(*) FROM openvpn_accounts") != "0" || panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != beforeAccounts {
			t.Error("the temporary user stayed on the server")
		}
		if panelBound("tcp", 443, "0A") || panelBound("udp", 500, "07") || panelBound("udp", 4500, "07") {
			t.Error("a closed port was opened")
		}
		if bytes.Contains(panelQuiet("ip", "netns", "list"), []byte("apov1")) || bytes.Contains(panelQuiet("ip", "-o", "link"), []byte("apov1")) {
			t.Error("the proof network stayed up")
		}
	})
	created = panelCreateOpenVPN(t, cfg, token, username)
	resource := panelOpenVPNResource(t, cfg, username)
	login = panelOpenVPNProfile(t, cfg, token, created.id, username)
	if !panelOpenVPNPublished(username, 20*time.Second) {
		t.Fatal("the stored login was not published")
	}
	panelOVPNUp(t)
	server := panelDeviceIPv4(t, "apovpn0")
	if !strings.HasPrefix(server, "10.71.") {
		t.Fatal("the product address was not assigned")
	}
	client = panelOVPNConnect(t, username, login)
	if leaked, ready := panelOVPNReady(client, resource, login, 25*time.Second); leaked {
		t.Fatal("the client output contained the login")
	} else if !ready {
		t.Fatalf("the client did not connect (%s)", panelOVPNMarker(client))
	}
	clientIP := panelOVPNClientIP(t)
	if !panelOVPNSpeed(clientIP) {
		t.Fatal("the saved speed was not applied")
	}
	if !panelOVPNPing(server) {
		t.Fatal("tunnel traffic did not flow")
	}
	if status, volume := panelPatchVolume(t, cfg, token, created.id, login, []byte(`{"data_limit_bytes":1}`)); status != 202 || volume != "set" {
		t.Fatalf("the volume was not saved status=%d", status)
	}
	if !panelOVPNEnded(client, resource, 30*time.Second) {
		t.Fatal("the volume did not end the live session")
	}
	panelOVPNStop(client)
	client = nil
	refused := panelOVPNConnect(t, username, login)
	client = refused
	if leaked, ready := panelOVPNReady(refused, resource, login, 12*time.Second); leaked {
		t.Fatal("the client output contained the login")
	} else if ready || panelOVPNListed(resource) {
		t.Fatal("the closed login was admitted")
	}
	panelOVPNStop(refused)
	client = nil
	if status, volume := panelPatchVolume(t, cfg, token, created.id, login, []byte(`{"data_limit_bytes":null}`)); status != 202 || volume != "cleared" {
		t.Fatalf("the volume was not cleared status=%d", status)
	}
	if !panelOVPNReleased(resource, 15*time.Second) {
		t.Fatal("clearing the volume did not release the login")
	}
	returned := panelOVPNConnect(t, username, login)
	client = returned
	if leaked, ready := panelOVPNReady(returned, resource, login, 25*time.Second); leaked {
		t.Fatal("the client output contained the login")
	} else if !ready {
		t.Fatalf("the same login did not return (%s)", panelOVPNMarker(returned))
	}
	panelOVPNStop(returned)
	client = nil
	panelRemoveUser(t, cfg, token, username, created)
	removed = true
	if !panelOVPNGone(resource, 75*time.Second) {
		t.Fatal("the deleted session stayed open")
	}
}

func panelCreateOpenVPN(t *testing.T, cfg Config, token []byte, username string) panelCreated {
	t.Helper()
	payload := []byte(`{"username":"` + username + `","wireguard_enabled":true,"openvpn_enabled":true,"anyconnect_enabled":false,"l2tp_ipsec_enabled":false,"node_ids":[1],"speed_limit_kbps":64,"is_active":true}`)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "POST", "/api/v1/users", payload, token)
		if status == 503 {
			clear(raw)
			time.Sleep(300 * time.Millisecond)
			continue
		}
		if status != 201 || bytes.Contains(raw, []byte("BEGIN")) {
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

func panelOpenVPNResource(t *testing.T, cfg Config, username string) string {
	t.Helper()
	resource := panelSQL(t, cfg, "SELECT resource_id::text FROM user_accounts WHERE username = '"+username+"' AND NOT deleted")
	if !panelResourceID(resource) {
		t.Fatal("the account was not stored")
	}
	return resource
}

func panelResourceID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if c < '0' || (c > '9' && c < 'a') || c > 'f' {
			return false
		}
	}
	return true
}

func panelOpenVPNProfile(t *testing.T, cfg Config, token []byte, id int64, username string) []byte {
	t.Helper()
	path := "/api/v1/users/" + strconv.FormatInt(id, 10) + "/subscription"
	deadline := time.Now().Add(30 * time.Second)
	var link string
	for time.Now().Before(deadline) && link == "" {
		status, raw := panelRequest(t, cfg, "GET", path, nil, token)
		if status == 200 {
			var body struct {
				Token string `json:"token"`
			}
			if json.Unmarshal(raw, &body) == nil && len(body.Token) == 64 {
				link = body.Token
			}
		}
		clear(raw)
		if link == "" {
			time.Sleep(time.Second)
		}
	}
	if len(link) != 64 {
		t.Fatal("the subscription was not ready")
	}
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "GET", "/api/v1/sub/"+link+"/openvpn", nil, nil)
		if status == 503 || status == 404 {
			clear(raw)
			time.Sleep(time.Second)
			continue
		}
		if status != 200 {
			clear(raw)
			t.Fatalf("the client file was not ready status=%d", status)
		}
		var body struct {
			Username string `json:"username"`
			Content  string `json:"content"`
			Password string `json:"password"`
		}
		err := json.Unmarshal(raw, &body)
		clear(raw)
		secret := []byte(body.Password)
		body.Password = ""
		if err != nil || body.Username != username || len(secret) != 20 || strings.Contains(body.Content, string(secret)) || strings.Contains(body.Content, "auth-user-pass ") || !strings.Contains(body.Content, "auth-user-pass\n") {
			clear(secret)
			body.Content = ""
			t.Fatal("the client file was not usable")
		}
		lines := strings.Split(body.Content, "\n")
		body.Content = ""
		remote := false
		auth := false
		for i, line := range lines {
			if strings.HasPrefix(line, "remote ") {
				lines[i] = "remote 192.0.2.9 41194"
				remote = true
			}
			if line == "auth-user-pass" {
				lines[i] = "auth-user-pass /var/tmp/apadana-ovpn-proof/auth.txt"
				auth = true
			}
		}
		if !remote || !auth {
			clear(secret)
			t.Fatal("the client file was not usable")
		}
		config := []byte(strings.Join(lines, "\n"))
		if bytes.Contains(config, secret) {
			clear(secret)
			clear(config)
			t.Fatal("the client file was not usable")
		}
		if err = os.RemoveAll("/var/tmp/apadana-ovpn-proof"); err != nil || os.MkdirAll("/var/tmp/apadana-ovpn-proof", 0o700) != nil || os.WriteFile("/var/tmp/apadana-ovpn-proof/client.ovpn", config, 0o600) != nil {
			clear(secret)
			clear(config)
			t.Fatal("the proof directory was not ready")
		}
		clear(config)
		return secret
	}
	t.Fatal("the client file was not ready")
	return nil
}

func panelOpenVPNPublished(username string, wait time.Duration) bool {
	needle := []byte(username + " ")
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		body, err := os.ReadFile("/var/lib/apadana/openvpn/passwords")
		found := err == nil && bytes.Contains(body, needle)
		clear(body)
		if found {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

func panelOVPNUp(t *testing.T) {
	t.Helper()
	if panelRun(t, "ip", "netns", "add", "apov1") != nil || panelRun(t, "ip", "link", "add", "apov1h", "type", "veth", "peer", "name", "apov1n") != nil {
		t.Fatal("the proof network did not start")
	}
	if panelRun(t, "ip", "link", "set", "apov1n", "netns", "apov1") != nil || panelRun(t, "ip", "addr", "add", "192.0.2.9/30", "dev", "apov1h") != nil || panelRun(t, "ip", "link", "set", "apov1h", "up") != nil {
		t.Fatal("the proof network did not start")
	}
	if panelRun(t, "ip", "netns", "exec", "apov1", "ip", "addr", "add", "192.0.2.10/30", "dev", "apov1n") != nil || panelRun(t, "ip", "netns", "exec", "apov1", "ip", "link", "set", "apov1n", "up") != nil || panelRun(t, "ip", "netns", "exec", "apov1", "ip", "link", "set", "lo", "up") != nil {
		t.Fatal("the proof network did not start")
	}
}

func panelOVPNDown() {
	_ = panelRun(nil, "ip", "netns", "del", "apov1")
	_ = panelRun(nil, "ip", "link", "del", "apov1h")
	_ = os.RemoveAll("/var/tmp/apadana-ovpn-proof")
}

func panelOVPNConnect(t *testing.T, username string, secret []byte) *exec.Cmd {
	t.Helper()
	auth := append(append([]byte(username), '\n'), secret...)
	auth = append(auth, '\n')
	if err := os.WriteFile("/var/tmp/apadana-ovpn-proof/auth.txt", auth, 0o600); err != nil {
		clear(auth)
		t.Fatal("the proof directory was not ready")
	}
	clear(auth)
	cmd := exec.Command("ip", "netns", "exec", "apov1", "openvpn", "--config", "/var/tmp/apadana-ovpn-proof/client.ovpn", "--connect-timeout", "20", "--verb", "1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal("the client did not start")
	}
	return cmd
}

func panelOVPNReady(cmd *exec.Cmd, resource string, secret []byte, wait time.Duration) (bool, bool) {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		out, _ := cmd.Stdout.(*bytes.Buffer)
		if out != nil && (bytes.Contains(out.Bytes(), secret) || bytes.Contains(out.Bytes(), []byte("BEGIN PRIVATE"))) {
			out.Reset()
			return true, false
		}
		if panelOVPNListed(resource) && panelOVPNHasAddress() {
			return false, true
		}
		if !panelAlive(cmd) {
			return false, false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false, false
}

func panelOVPNStop(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}
	if out, ok := cmd.Stdout.(*bytes.Buffer); ok {
		out.Reset()
	}
}

func panelOVPNMarker(cmd *exec.Cmd) string {
	out, _ := cmd.Stdout.(*bytes.Buffer)
	if out == nil {
		return "silent"
	}
	buf := out.Bytes()
	switch {
	case bytes.Contains(buf, []byte("Initialization Sequence Completed")):
		return "up"
	case bytes.Contains(buf, []byte("AUTH_FAILED")) || bytes.Contains(buf, []byte("auth-failure")):
		return "auth"
	case bytes.Contains(buf, []byte("TLS Error")) || bytes.Contains(buf, []byte("TLS handshake")):
		return "tls"
	case bytes.Contains(buf, []byte("Connection refused")) || bytes.Contains(buf, []byte("Network is unreachable")) || bytes.Contains(buf, []byte("timed out")):
		return "route"
	case bytes.Contains(buf, []byte("TUNSETIFF")) || bytes.Contains(buf, []byte("Cannot allocate TUN")):
		return "tun"
	case bytes.Contains(buf, []byte("Options error")) || bytes.Contains(buf, []byte("unrecognized option")):
		return "options"
	case len(bytes.TrimSpace(buf)) == 0:
		return "silent"
	default:
		return "unrecognized"
	}
}

func panelOVPNHasAddress() bool {
	out := panelQuiet("ip", "netns", "exec", "apov1", "ip", "-4", "-o", "addr", "show")
	defer clear(out)
	for _, field := range strings.Fields(string(out)) {
		ip, _, ok := strings.Cut(field, "/")
		if ok && strings.HasPrefix(ip, "10.71.") && panelIPv4(ip) {
			return true
		}
	}
	return false
}

func panelOVPNClientIP(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		out := panelQuiet("ip", "netns", "exec", "apov1", "ip", "-4", "-o", "addr", "show")
		for _, field := range strings.Fields(string(out)) {
			ip, _, ok := strings.Cut(field, "/")
			if ok && strings.HasPrefix(ip, "10.71.") && panelIPv4(ip) {
				clear(out)
				return ip
			}
		}
		clear(out)
		time.Sleep(time.Second)
	}
	t.Fatal("the client address was not assigned")
	return ""
}

func panelOVPNSpeed(ip string) bool {
	if !strings.HasPrefix(ip, "10.71.") || !panelIPv4(ip) {
		return false
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		filter := panelQuiet("tc", "filter", "show", "dev", "apovpn0")
		class := panelQuiet("tc", "class", "show", "dev", "apovpn0")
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
		matched := false
		if classid != "" {
			for _, line := range strings.Split(string(class), "\n") {
				seen := false
				for _, field := range strings.Fields(line) {
					if field == classid {
						seen = true
					}
				}
				if seen && (strings.Contains(line, "64kbit") || strings.Contains(line, "64Kbit")) {
					matched = true
				}
			}
		}
		clear(filter)
		clear(class)
		if matched {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

func panelOVPNPing(server string) bool {
	cmd := exec.Command("ip", "netns", "exec", "apov1", "ping", "-c", "3", "-s", "1000", "-W", "1", "-n", server)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, _ := cmd.CombinedOutput()
	ok := bytes.Contains(out, []byte("bytes from"))
	clear(out)
	return ok
}

func panelOVPNEnded(cmd *exec.Cmd, resource string, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if panelAlive(cmd) && !panelOVPNListed(resource) && panelOVPNHeld(resource) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func panelOVPNReleased(resource string, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if !panelOVPNHeld(resource) {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

func panelOVPNGone(resource string, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if !panelOVPNListed(resource) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}

func panelOVPNListed(resource string) bool {
	if !panelResourceID(resource) {
		return false
	}
	conn, err := net.DialTimeout("unix", "/var/lib/apadana/openvpn/mgmt.sock", 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for !bytes.Contains(buf, []byte("\n")) && len(buf) < 4096 {
		n, readErr := conn.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if readErr != nil {
			clear(buf)
			return false
		}
	}
	if _, err = conn.Write([]byte("status 2\n")); err != nil {
		clear(buf)
		return false
	}
	buf = buf[:0]
	for !bytes.Contains(buf, []byte("END\n")) && len(buf) < 1<<20 {
		n, readErr := conn.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if readErr != nil {
			break
		}
	}
	listed := bytes.Contains(buf, []byte("CLIENT_LIST,"+resource+","))
	clear(buf)
	clear(tmp)
	return listed
}

func panelOVPNHeld(resource string) bool {
	body, err := os.ReadFile("/var/lib/apadana/openvpn/held")
	if err != nil {
		return false
	}
	defer clear(body)
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == resource {
			return true
		}
	}
	return false
}
