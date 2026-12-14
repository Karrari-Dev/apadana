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

func TestPanelUserL2TPSpeedApplies(t *testing.T) {
	if os.Getenv("APADANA_L2TP_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel speed test needs root")
	}
	if _, err := exec.LookPath("xl2tpd"); err != nil {
		t.Fatal("xl2tpd was not installed")
	}
	const username = "l2tpsp1"
	if !panelSafeName(username) || !panelBound("udp", 1701, "07") || panelBound("udp", 1702, "07") || panelBound("tcp", 443, "0A") {
		t.Fatal("the product listener was not ready")
	}
	if strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-panel"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-local-node"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "strongswan"))) == "active" {
		t.Fatal("the panel roles were not active")
	}
	cfg := panelSpeedConfig(t)
	if panelSQL(t, cfg, "SELECT count(*) FROM l2tp_accounts") != "0" || panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") != "0" {
		t.Fatal("the listener was not empty")
	}
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	beforeAccounts := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	var created panelCreated
	var secret []byte
	var client *exec.Cmd
	removed := false
	t.Cleanup(func() {
		panelL2TPStop(client)
		panelL2TPKillProof()
		clear(secret)
		_ = os.RemoveAll("/var/tmp/apadana-l2tp-speed")
		if !removed {
			panelRemoveUser(t, cfg, token, username, created)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if panelSQL(t, cfg, "SELECT count(*) FROM l2tp_accounts") == "0" && panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") == "0" && panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == beforeAccounts && !panelBound("udp", 1702, "07") {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if panelSQL(t, cfg, "SELECT count(*) FROM l2tp_accounts") != "0" || panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != beforeAccounts || panelBound("udp", 1702, "07") {
			t.Error("the temporary user stayed on the server")
		}
		if panelBound("tcp", 443, "0A") || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "strongswan-starter"))) == "active" {
			t.Error("a closed port was opened")
		}
	})
	created = panelCreateL2TP(t, cfg, token, username)
	secret = panelL2TPSecret(t, cfg, token, created.id, username)
	if !panelL2TPPublished(username, 20*time.Second) {
		t.Fatal("the stored login was not published")
	}
	client = panelL2TPDial(t, username, secret)
	iface := panelL2TPIface(t, username, client, secret)
	if !panelL2TPClass(iface, true, 20*time.Second) || !panelAlive(client) {
		t.Fatal("the saved speed was not applied")
	}
	if status, speed := panelPatchSpeed(t, cfg, token, created.id, secret, []byte(`{"speed_limit_kbps":null}`)); status != 202 || speed != "cleared" {
		t.Fatalf("the speed was not cleared status=%d", status)
	}
	if !panelL2TPClass(iface, false, 20*time.Second) || !panelL2TPCallUp(username, iface) || !panelAlive(client) {
		t.Fatal("clearing the speed did not release the call")
	}
	panelL2TPStop(client)
	client = nil
	panelRemoveUser(t, cfg, token, username, created)
	removed = true
}

func panelCreateL2TP(t *testing.T, cfg Config, token []byte, username string) panelCreated {
	t.Helper()
	payload := []byte(`{"username":"` + username + `","wireguard_enabled":true,"openvpn_enabled":false,"anyconnect_enabled":false,"l2tp_ipsec_enabled":true,"node_ids":[1],"speed_limit_kbps":64,"is_active":true}`)
	deadline := time.Now().Add(30 * time.Second)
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

func panelL2TPSecret(t *testing.T, cfg Config, token []byte, id int64, username string) []byte {
	t.Helper()
	path := "/api/v1/users/" + strconv.FormatInt(id, 10) + "/l2tp/export?node_id=1"
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "GET", path, nil, token)
		if status == 404 || status == 503 || status == 409 {
			clear(raw)
			time.Sleep(time.Second)
			continue
		}
		if status != 200 {
			clear(raw)
			t.Fatalf("the stored login was not ready status=%d", status)
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
			IpsecPSK string `json:"ipsec_psk"`
			Server   string `json:"server"`
			Config   string `json:"config"`
		}
		err := json.Unmarshal(raw, &body)
		clear(raw)
		secret := []byte(body.Password)
		body.Password = ""
		body.IpsecPSK = ""
		body.Server = ""
		body.Config = ""
		if err != nil || body.Username != username || len(secret) != 20 {
			clear(secret)
			t.Fatal("the stored login was not ready")
		}
		return secret
	}
	t.Fatal("the stored login was not ready")
	return nil
}

func panelL2TPPublished(username string, wait time.Duration) bool {
	needle := []byte("\n" + username + " * ")
	begin := []byte("# APADANA-L2TP-BEGIN\n")
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		body, err := os.ReadFile("/etc/ppp/chap-secrets")
		found := false
		if err == nil {
			if start := bytes.Index(body, begin); start >= 0 {
				rest := body[start+len(begin):]
				if end := bytes.Index(rest, []byte("# APADANA-L2TP-END\n")); end >= 0 {
					found = bytes.Contains(rest[:end], needle) || bytes.HasPrefix(rest[:end], needle[1:])
				}
			}
		}
		clear(body)
		if found {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

func panelL2TPDial(t *testing.T, username string, secret []byte) *exec.Cmd {
	t.Helper()
	dir := "/var/tmp/apadana-l2tp-speed"
	if err := os.RemoveAll(dir); err != nil || os.MkdirAll(dir, 0o700) != nil {
		t.Fatal("the proof directory was not ready")
	}
	options := "user " + username + "\npassword " + string(secret) + "\nname " + username + "\nremotename apadana\nnoauth\nrefuse-pap\nrefuse-eap\nnodefaultroute\nnoipdefault\nnobsdcomp\nnovj\nmtu 1400\nmru 1400\n"
	conf := "[global]\nport = 1702\nlisten-addr = 127.0.0.1\naccess control = no\n\n[lac proof]\nlns = 127.0.0.1\nredial = no\nautodial = yes\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = no\nname = " + username + "\npppoptfile = " + dir + "/options\nlength bit = yes\n"
	if err := os.WriteFile(dir+"/options", []byte(options), 0o600); err != nil || os.WriteFile(dir+"/xl2tpd.conf", []byte(conf), 0o600) != nil {
		t.Fatal("the proof directory was not ready")
	}
	cmd := exec.Command("xl2tpd", "-D", "-c", dir+"/xl2tpd.conf", "-p", dir+"/xl2tpd.pid", "-C", dir+"/control")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal("the client did not start")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addr, err := net.ResolveUnixAddr("unixgram", dir+"/control")
		if err == nil {
			conn, dialErr := net.DialUnix("unixgram", nil, addr)
			if dialErr == nil {
				_, _ = conn.Write([]byte("c proof"))
				_ = conn.Close()
				return cmd
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return cmd
}

func panelL2TPIface(t *testing.T, username string, cmd *exec.Cmd, secret []byte) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if panelL2TPLeaked(cmd, secret) {
			t.Fatal("the client output contained the login")
		}
		if !panelAlive(cmd) {
			t.Fatalf("the call did not come up (%s)", panelL2TPMarker(cmd))
		}
		iface, ok := panelL2TPReadIface(username)
		if ok {
			return iface
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("the call did not come up (%s)", panelL2TPMarker(cmd))
	return ""
}

func panelL2TPReadIface(username string) (string, bool) {
	body, err := os.ReadFile("/var/lib/apadana/l2tp/calls/" + username)
	if err != nil {
		return "", false
	}
	defer clear(body)
	_, rest, found := bytes.Cut(body, []byte{'\n'})
	if !found {
		return "", false
	}
	line, _, _ := bytes.Cut(rest, []byte{'\n'})
	iface := strings.TrimSpace(string(line))
	if len(iface) < 4 || len(iface) > 7 || !strings.HasPrefix(iface, "ppp") {
		return "", false
	}
	for _, c := range iface[3:] {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return iface, true
}

func panelL2TPCallUp(username, iface string) bool {
	got, ok := panelL2TPReadIface(username)
	return ok && got == iface
}

func panelL2TPClass(iface string, want bool, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		out := panelQuiet("tc", "class", "show", "dev", iface)
		has := bytes.Contains(out, []byte("64Kbit")) || bytes.Contains(out, []byte("64kbit"))
		clear(out)
		if has == want {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}

func panelPatchSpeed(t *testing.T, cfg Config, token []byte, id int64, secret, payload []byte) (int, string) {
	t.Helper()
	path := "/api/v1/users/" + strconv.FormatInt(id, 10)
	for range 3 {
		status, raw := panelRequest(t, cfg, "GET", path, nil, token)
		revision := int64(0)
		if status == 200 {
			var body struct {
				Revision int64 `json:"revision"`
			}
			if json.Unmarshal(raw, &body) == nil {
				revision = body.Revision
			}
		}
		clear(raw)
		if revision < 1 {
			return status, "missing"
		}
		req := panelNewRequest(t, cfg, "PATCH", path, payload, token)
		req.Header.Set("If-Match", `"`+strconv.FormatInt(revision, 10)+`"`)
		status, raw = panelDo(t, req)
		echoed := bytes.Contains(raw, secret)
		speed := "missing"
		if status == 200 || status == 202 {
			var body struct {
				Speed *int64 `json:"speed_limit_kbps"`
			}
			if json.Unmarshal(raw, &body) == nil {
				if body.Speed == nil {
					speed = "cleared"
				} else if *body.Speed == 64 {
					speed = "set"
				} else {
					speed = "other"
				}
			}
		}
		clear(raw)
		if echoed {
			t.Fatal("the panel echoed the login")
		}
		if status != 409 {
			return status, speed
		}
		time.Sleep(300 * time.Millisecond)
	}
	return 409, "conflict"
}

func panelL2TPStop(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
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
	panelL2TPKillProof()
}

func panelL2TPKillProof() {
	needle := []byte("/var/tmp/apadana-l2tp-speed/")
	for _, pid := range panelProcIDs() {
		raw, err := os.ReadFile("/proc/" + pid + "/cmdline")
		if err != nil || !bytes.Contains(raw, needle) {
			clear(raw)
			continue
		}
		clear(raw)
		if n, conv := strconv.Atoi(pid); conv == nil && n > 1 {
			_ = syscall.Kill(n, syscall.SIGTERM)
		}
	}
}

func panelProcIDs() []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if entry.Name() != "" && entry.Name()[0] >= '1' && entry.Name()[0] <= '9' {
			out = append(out, entry.Name())
		}
	}
	return out
}

func panelL2TPLeaked(cmd *exec.Cmd, secret []byte) bool {
	out, _ := cmd.Stdout.(*bytes.Buffer)
	if out == nil || len(secret) == 0 {
		return false
	}
	leaked := bytes.Contains(out.Bytes(), secret)
	if leaked {
		out.Reset()
	}
	return leaked
}

func panelL2TPMarker(cmd *exec.Cmd) string {
	out, _ := cmd.Stdout.(*bytes.Buffer)
	if out == nil || len(bytes.TrimSpace(out.Bytes())) == 0 {
		return "silent"
	}
	buf := out.Bytes()
	switch {
	case bytes.Contains(buf, []byte("Address already in use")):
		return "busy"
	case bytes.Contains(buf, []byte("Connection refused")):
		return "refused"
	default:
		return "unrecognized"
	}
}
