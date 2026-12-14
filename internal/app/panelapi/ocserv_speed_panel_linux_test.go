//go:build linux

package panelapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/ocserv"
)

func TestPanelUserKeepsItsAnyConnectSpeed(t *testing.T) {
	if os.Getenv("APADANA_OCSERV_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel speed test needs root")
	}
	cfg := panelSpeedConfig(t)
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	beforeAccounts := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	beforePasswords := panelFileSize("/var/lib/apadana/ocserv/passwd")
	if beforePasswords != 0 {
		t.Fatal("the product login file was not empty")
	}
	const username = "ocspdtst"
	var created panelCreated
	deleted := false
	t.Cleanup(func() {
		if !deleted {
			target := created
			if target.id < 1 {
				target = panelFindUser(t, cfg, username)
			}
			panelDeleteUser(t, cfg, token, target)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if panelFileSize("/var/lib/apadana/ocserv/passwd") == 0 && panelSQL(t, cfg, "SELECT count(*) FROM ocserv_accounts") == "0" && panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == beforeAccounts {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if panelFileSize("/var/lib/apadana/ocserv/passwd") != 0 {
			t.Error("the product login file was left populated")
		}
		if panelSQL(t, cfg, "SELECT count(*) FROM ocserv_accounts") != "0" {
			t.Error("an AnyConnect account was left stored")
		}
		if panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != beforeAccounts {
			t.Error("the account count changed")
		}
	})
	created = panelCreateUser(t, cfg, token, username)
	resource, secret := panelOpenPassword(t, cfg, username)
	defer clear(secret)
	pin := panelCertPin(t, "/var/lib/apadana/ocserv/server.crt")
	client := panelStartClient(t, resource, secret, pin, ocserv.ProductSettings().Port)
	defer panelStopClient(client)
	device := panelWaitSpeed(t, resource)
	if !ocservDevice(device) {
		t.Fatal("speed was installed on another tunnel")
	}
	panelStopClient(client)
	client = nil
	panelDeleteUser(t, cfg, token, created)
	deleted = true
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if panelFileSize("/var/lib/apadana/ocserv/passwd") == 0 && panelSQL(t, cfg, "SELECT count(*) FROM ocserv_accounts") == "0" {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatal("the deleted account stayed on the listener")
}

type panelCreated struct {
	id, revision int64
}

func panelSpeedConfig(t *testing.T) Config {
	t.Helper()
	raw, err := os.ReadFile("/etc/apadana/panel-api.json")
	if err != nil {
		t.Fatal("panel config was not readable")
	}
	var cfg Config
	if json.Unmarshal(raw, &cfg) != nil || cfg.Origin == "" || cfg.ListenAddress == "" || cfg.SecretKeyringFile == "" || cfg.Postgres.Database == "" || cfg.Postgres.SocketDirectory == "" {
		t.Fatal("panel config was not usable")
	}
	return cfg
}

func panelAdmin(t *testing.T) (string, []byte) {
	t.Helper()
	raw, err := os.ReadFile("/root/apadana-install/admin.json")
	if err != nil {
		t.Fatal("admin file was not readable")
	}
	defer clear(raw)
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Username == "" || body.Password == "" {
		t.Fatal("admin file was not usable")
	}
	return body.Username, []byte(body.Password)
}

func panelLogin(t *testing.T, cfg Config, username string, password []byte) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"username": username, "password": string(password)})
	if err != nil {
		t.Fatal("login was not sent")
	}
	defer clear(payload)
	status, raw := panelRequest(t, cfg, "POST", "/api/v1/auth/login", payload, nil)
	defer clear(raw)
	if status != 200 {
		t.Fatalf("login was rejected status=%d", status)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(raw, &body) != nil || body.AccessToken == "" {
		t.Fatal("login was rejected")
	}
	return []byte(body.AccessToken)
}

func panelCreateUser(t *testing.T, cfg Config, token []byte, username string) panelCreated {
	t.Helper()
	payload := []byte(`{"username":"` + username + `","wireguard_enabled":true,"anyconnect_enabled":true,"node_ids":[1],"speed_limit_kbps":64,"is_active":true}`)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "POST", "/api/v1/users", payload, token)
		if status == 503 {
			clear(raw)
			time.Sleep(300 * time.Millisecond)
			continue
		}
		defer clear(raw)
		if status != 201 {
			t.Fatalf("the test user was not created status=%d", status)
		}
		var body struct {
			ID       int64 `json:"id"`
			Revision int64 `json:"revision"`
		}
		if json.Unmarshal(raw, &body) != nil || body.ID < 1 || body.Revision < 1 {
			t.Fatal("the test user was not created")
		}
		return panelCreated{id: body.ID, revision: body.Revision}
	}
	t.Fatal("the test user was not created")
	return panelCreated{}
}

func panelDeleteUser(t *testing.T, cfg Config, token []byte, created panelCreated) {
	t.Helper()
	if created.id < 1 {
		return
	}
	req := panelNewRequest(t, cfg, "DELETE", "/api/v1/users/"+strconv.FormatInt(created.id, 10), nil, token)
	req.Header.Set("If-Match", `"`+strconv.FormatInt(created.revision, 10)+`"`)
	status, raw := panelDo(t, req)
	clear(raw)
	if status != 202 && status != 404 {
		t.Fatalf("the test user was not deleted status=%d", status)
	}
}

func panelFindUser(t *testing.T, cfg Config, username string) panelCreated {
	t.Helper()
	if !panelSafeName(username) {
		return panelCreated{}
	}
	line := panelSQL(t, cfg, "SELECT id::text || '|' || revision::text FROM user_accounts WHERE username = '"+username+"' AND NOT deleted")
	parts := strings.Split(line, "|")
	if len(parts) != 2 {
		return panelCreated{}
	}
	id, err1 := strconv.ParseInt(parts[0], 10, 64)
	revision, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || id < 1 || revision < 1 {
		return panelCreated{}
	}
	return panelCreated{id: id, revision: revision}
}

func panelOpenPassword(t *testing.T, cfg Config, username string) (string, []byte) {
	t.Helper()
	if !panelSafeName(username) {
		t.Fatal("the stored login was not issued")
	}
	query := "SELECT u.resource_id::text || '|' || a.password_id::text || '|' || a.key_id::text || '|' || a.node_id::text || '|' || a.generation::text || '|' || a.credential_revision::text || '|' || a.password_version::text || '|' || a.issued_at::text || '|' || encode(a.password_nonce,'hex') || '|' || encode(a.password_ciphertext,'hex') FROM ocserv_accounts a JOIN user_accounts u ON u.resource_id = a.user_resource_id WHERE u.username = '" + username + "' AND NOT u.deleted"
	var line string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		line = panelSQL(t, cfg, query)
		if strings.Count(line, "|") == 9 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	parts := strings.Split(line, "|")
	clear([]byte(line))
	if len(parts) != 10 {
		t.Fatal("the stored login was not issued")
	}
	generation, err1 := strconv.ParseInt(parts[4], 10, 64)
	revision, err2 := strconv.ParseInt(parts[5], 10, 64)
	version, err3 := strconv.ParseInt(parts[6], 10, 64)
	issued, err4 := strconv.ParseInt(parts[7], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || generation < 1 || revision < 1 || version < 1 || issued < 1 {
		t.Fatal("the stored login was not issued")
	}
	resource := string([]byte(parts[0]))
	secret := panelRevealLogin(t, cfg, panelSealedLogin{
		Resource: resource, PasswordID: parts[1], KeyID: parts[2], NodeID: parts[3],
		Generation: generation, Revision: revision, Version: version, Issued: issued,
		Nonce: parts[8], Body: parts[9],
	})
	if !panelSafeName(username) {
		t.Fatal("the stored login was not the panel username")
	}
	return username, secret
}

func panelSafeName(name string) bool {
	if len(name) < 3 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 'a' || c > 'z' {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

type panelSealedLogin struct {
	Resource   string `json:"resource"`
	PasswordID string `json:"password_id"`
	KeyID      string `json:"key_id"`
	NodeID     string `json:"node_id"`
	Generation int64  `json:"generation"`
	Revision   int64  `json:"revision"`
	Version    int64  `json:"version"`
	Issued     int64  `json:"issued"`
	Nonce      string `json:"nonce"`
	Body       string `json:"body"`
}

func TestMain(m *testing.M) {
	if os.Getenv("APADANA_OCSERV_OPEN") == "1" {
		os.Exit(panelOpenChild())
	}
	os.Exit(m.Run())
}

func panelOpenChild() int {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return 1
	}
	var in panelSealedLogin
	if json.Unmarshal(raw, &in) != nil {
		clear(raw)
		return 1
	}
	clear(raw)
	box, key, err := secretbox.LoadActive(os.Getenv("APADANA_OCSERV_KEYRING"))
	if err != nil || box == nil || in.KeyID == "" || in.KeyID != box.ActiveID() {
		clear(key[:])
		return 1
	}
	defer clear(key[:])
	nonceRaw, err := hex.DecodeString(in.Nonce)
	body, bodyErr := hex.DecodeString(in.Body)
	if err != nil || bodyErr != nil || len(nonceRaw) != 12 || len(body) != 36 {
		clear(key[:])
		clear(nonceRaw)
		clear(body)
		return 1
	}
	var nonce [12]byte
	copy(nonce[:], nonceRaw)
	clear(nonceRaw)
	secret, err := ocserv.OpenPassword(key, ocserv.Material{
		KeyID: in.KeyID, NodeID: in.NodeID, ResourceID: in.Resource, PasswordID: in.PasswordID,
		Generation: in.Generation, CredentialRevision: in.Revision, PasswordVersion: in.Version, Now: in.Issued,
	}, ocserv.Sealed{Version: 1, KeyID: in.KeyID, Nonce: nonce, Ciphertext: body})
	clear(body)
	if err != nil || len(secret) != 20 {
		clear(secret)
		return 1
	}
	_, err = os.Stdout.Write(secret)
	clear(secret)
	if err != nil {
		return 1
	}
	return 0
}

func panelRevealLogin(t *testing.T, cfg Config, sealed panelSealedLogin) []byte {
	t.Helper()
	owner := panelFileOwner(t, cfg.SecretKeyringFile)
	payload, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal("the stored login did not open")
	}
	defer clear(payload)
	cmd := exec.Command("runuser", "-u", owner, "--", panelOpenBinary(t))
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "APADANA_OCSERV_OPEN=1", "APADANA_OCSERV_KEYRING=" + cfg.SecretKeyringFile}
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	secret := append([]byte(nil), stdout.Bytes()...)
	clear(stdout.Bytes())
	clear(stderr.Bytes())
	if err != nil || len(secret) != 20 {
		clear(secret)
		t.Fatal("the stored login did not open")
	}
	return secret
}

func panelFileOwner(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal("the login key was not available")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("the login key was not available")
	}
	out, err := exec.Command("getent", "passwd", strconv.FormatUint(uint64(stat.Uid), 10)).Output()
	name := ""
	if err == nil {
		name = strings.TrimSpace(strings.SplitN(string(out), ":", 2)[0])
	}
	if name == "" || strings.ContainsAny(name, " \t/") {
		t.Fatal("the login key was not available")
	}
	return name
}

func panelOpenBinary(t *testing.T) string {
	t.Helper()
	src, err := os.Executable()
	if err != nil {
		t.Fatal("the login opener was not available")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal("the login opener was not available")
	}
	const dst = "/var/tmp/apadana-ocserv-open"
	if err := os.WriteFile(dst, raw, 0o755); err != nil {
		t.Fatal("the login opener was not available")
	}
	t.Cleanup(func() { _ = os.Remove(dst) })
	return dst
}

func panelWaitSpeed(t *testing.T, resource string) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("occtl", "-n", "-j", "-s", "/var/lib/apadana/ocserv/occtl.sock", "show", "user", resource).CombinedOutput()
		device, ok := panelSessionDevice(out, resource)
		if err == nil && ok {
			class := panelCommand("tc", "class", "show", "dev", device)
			filter := panelCommand("tc", "filter", "show", "dev", device)
			if bytes.Contains(class, []byte("64Kbit")) || bytes.Contains(class, []byte("64kbit")) {
				if bytes.Contains(filter, []byte("classid 1:")) {
					return device
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatal("the saved speed was not applied")
	return ""
}

func ocservDevice(device string) bool {
	return strings.HasPrefix(device, "apocs") && !strings.Contains(device, "wg") && !strings.Contains(device, "ovpn")
}

func panelSessionDevice(body []byte, resource string) (string, bool) {
	var rows []map[string]any
	if json.Unmarshal(bytes.TrimSpace(body), &rows) != nil {
		var one map[string]any
		if json.Unmarshal(bytes.TrimSpace(body), &one) != nil {
			return "", false
		}
		rows = []map[string]any{one}
	}
	for _, row := range rows {
		if row["Username"] != resource {
			continue
		}
		device, _ := row["Device"].(string)
		if strings.HasPrefix(device, "apocs") {
			return device, true
		}
	}
	return "", false
}

func panelOperation() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

func panelStartClient(t *testing.T, username string, password []byte, pin string, port int) *exec.Cmd {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	var last []byte
	sawFile := false
	for time.Now().Before(deadline) {
		if panelFileSize("/var/lib/apadana/ocserv/passwd") <= 0 {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		sawFile = true
		cmd := exec.Command("openconnect", "--protocol=anyconnect", "--user="+username, "--passwd-on-stdin", "--no-dtls", "--script=/bin/true", "--servercert", "pin-sha256:"+pin, "127.0.0.1:"+strconv.Itoa(port))
		var buf bytes.Buffer
		cmd.Stdin = bytes.NewReader(append(append([]byte(nil), password...), '\n'))
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		if err := cmd.Start(); err != nil {
			clear(last)
			t.Fatal("client did not start")
		}
		attempt := time.Now().Add(8 * time.Second)
		configured := false
		for time.Now().Before(attempt) {
			if bytes.Contains(buf.Bytes(), []byte("Configured as")) {
				configured = true
				break
			}
			if !panelAlive(cmd) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if configured {
			if bytes.Contains(buf.Bytes(), password) {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
				clear(buf.Bytes())
				clear(last)
				t.Fatal("the client output contained the login")
			}
			clear(last)
			return cmd
		}
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		clear(last)
		last = append([]byte(nil), buf.Bytes()...)
		clear(buf.Bytes())
		time.Sleep(300 * time.Millisecond)
	}
	marker := "file-empty"
	if sawFile {
		marker = panelClientMarker(last)
	}
	clear(last)
	t.Fatalf("the stored login was not admitted (%s)", marker)
	return nil
}

func panelAlive(cmd *exec.Cmd) bool {
	return cmd != nil && cmd.Process != nil && cmd.Process.Signal(syscall.Signal(0)) == nil
}

func panelClientMarker(buf []byte) string {
	switch {
	case bytes.Contains(buf, []byte("Login failed")):
		return "login-failed"
	case bytes.Contains(buf, []byte("certificate")) || bytes.Contains(buf, []byte("Certificate")):
		return "certificate"
	case bytes.Contains(buf, []byte("Connection refused")) || bytes.Contains(buf, []byte("Failed to connect")):
		return "refused"
	case bytes.Contains(buf, []byte("Password:")):
		return "prompt"
	case len(bytes.TrimSpace(buf)) == 0:
		return "silent"
	default:
		return "unrecognized"
	}
}

func panelStopClient(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

func panelCertPin(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("certificate was not readable")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("certificate was not readable")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal("certificate was not readable")
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func panelRequest(t *testing.T, cfg Config, method, path string, payload, token []byte) (int, []byte) {
	t.Helper()
	return panelDo(t, panelNewRequest(t, cfg, method, path, payload, token))
}

func panelNewRequest(t *testing.T, cfg Config, method, path string, payload, token []byte) *http.Request {
	t.Helper()
	parsed, err := url.Parse(cfg.Origin)
	if err != nil || parsed.Host == "" {
		t.Fatal("panel origin was not usable")
	}
	host := parsed.Host
	_, port, err := net.SplitHostPort(cfg.ListenAddress)
	if err != nil {
		t.Fatal("panel listen address was not usable")
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:"+port+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal("request was not built")
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	if len(token) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(token))
		if method != "GET" {
			req.Header.Set("Idempotency-Key", panelOperation())
		}
	}
	return req
}

func panelDo(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal("the panel did not answer")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal("the panel did not answer")
	}
	return resp.StatusCode, raw
}

func panelSQL(t *testing.T, cfg Config, query string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "runuser", "-u", "postgres", "--", "psql", "-h", cfg.Postgres.SocketDirectory, "-d", cfg.Postgres.Database, "-Atc", query)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal("the account store was not readable")
	}
	lines := []string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.Contains(line, "could not change directory") {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

func panelCommand(name string, args ...string) []byte {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, _ := cmd.CombinedOutput()
	return out
}

func panelFileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return info.Size()
}

func TestPanelUserAnyConnectVolumeCloses(t *testing.T) {
	if os.Getenv("APADANA_OCSERV_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel volume test needs root")
	}
	const username = "ocsvol1"
	if !panelSafeName(username) {
		t.Fatal("the test name was not accepted")
	}
	port := ocserv.ProductSettings().Port
	if !panelBound("tcp", port, "0A") || !panelBound("udp", port, "07") || panelBound("tcp", 443, "0A") {
		t.Fatal("the product listener was not ready")
	}
	if strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-panel"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-local-node"))) != "active" {
		t.Fatal("the panel roles were not active")
	}
	cfg := panelSpeedConfig(t)
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	beforeAccounts := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	if panelFileSize("/var/lib/apadana/ocserv/passwd") != 0 || panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") != "0" {
		t.Fatal("the listener was not empty")
	}
	var created panelCreated
	var aliveClient *exec.Cmd
	removed := false
	t.Cleanup(func() {
		panelStopClient(aliveClient)
		if !removed {
			panelRemoveUser(t, cfg, token, username, created)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if panelFileSize("/var/lib/apadana/ocserv/passwd") == 0 && panelSQL(t, cfg, "SELECT count(*) FROM ocserv_accounts") == "0" && panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") == "0" && panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == beforeAccounts {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if panelFileSize("/var/lib/apadana/ocserv/passwd") != 0 || panelSQL(t, cfg, "SELECT count(*) FROM ocserv_accounts") != "0" || panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != beforeAccounts {
			t.Error("the temporary user stayed on the server")
		}
		if panelBound("tcp", 443, "0A") || panelBound("udp", 500, "07") || panelBound("udp", 4500, "07") {
			t.Error("a closed port was opened")
		}
	})
	created = panelCreateUser(t, cfg, token, username)
	login, secret := panelOpenPassword(t, cfg, username)
	defer clear(secret)
	if login != username {
		t.Fatal("the stored login was not issued")
	}
	pin := panelCertPin(t, "/var/lib/apadana/ocserv/server.crt")
	beforeNet := panelNetNames()
	client := panelStartClient(t, login, secret, pin, port)
	aliveClient = client
	device := panelWaitSpeed(t, login)
	if !ocservDevice(device) {
		t.Fatal("speed was installed on another tunnel")
	}
	if status, volume := panelPatchVolume(t, cfg, token, created.id, secret, []byte(`{"data_limit_bytes":1}`)); status != 202 || volume != "set" {
		t.Fatalf("the volume was not saved status=%d", status)
	}
	ended, stillRunning := panelWaitClosed(client, login)
	if !ended {
		tun := panelNewTun(beforeNet)
		if panelPushTun(tun) {
			ended, stillRunning = panelWaitClosed(client, login)
		}
	}
	if !ended || !stillRunning {
		t.Fatal("the volume did not end the live session")
	}
	if !panelWaitHeld(login, true) {
		t.Fatal("the closed login was not held")
	}
	panelStopClient(client)
	aliveClient = nil
	if panelAdmit(t, login, secret, pin, port) {
		t.Fatal("the closed login was admitted")
	}
	if status, volume := panelPatchVolume(t, cfg, token, created.id, secret, []byte(`{"data_limit_bytes":null}`)); status != 202 || volume != "cleared" {
		t.Fatalf("the volume was not cleared status=%d", status)
	}
	if !panelWaitHeld(login, false) {
		t.Fatal("the open login stayed held")
	}
	again := panelStartClient(t, login, secret, pin, port)
	aliveClient = again
	if !panelSessionUp(login) {
		t.Fatal("the same login did not return")
	}
	panelStopClient(again)
	aliveClient = nil
	panelRemoveUser(t, cfg, token, username, created)
	removed = true
}

func panelPatchVolume(t *testing.T, cfg Config, token []byte, id int64, secret, payload []byte) (int, string) {
	t.Helper()
	if id < 1 {
		return 0, "missing"
	}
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
		volume := "missing"
		if status == 200 || status == 202 {
			var body struct {
				Limit *int64 `json:"data_limit_bytes"`
			}
			if json.Unmarshal(raw, &body) == nil {
				if body.Limit == nil {
					volume = "cleared"
				} else if *body.Limit == 1 {
					volume = "set"
				} else {
					volume = "other"
				}
			}
		}
		clear(raw)
		if echoed {
			t.Fatal("the panel echoed the login")
		}
		if status != 409 {
			return status, volume
		}
		time.Sleep(300 * time.Millisecond)
	}
	return 409, "conflict"
}

func panelRemoveUser(t *testing.T, cfg Config, token []byte, username string, created panelCreated) {
	t.Helper()
	id := created.id
	if id < 1 {
		id = panelFindUser(t, cfg, username).id
	}
	if id < 1 || len(token) == 0 {
		return
	}
	path := "/api/v1/users/" + strconv.FormatInt(id, 10)
	for attempt := 0; attempt < 3; attempt++ {
		status, revision := panelStableUser(t, cfg, token, path)
		if status == 404 {
			return
		}
		if revision < 1 {
			t.Fatal("the test user was not deleted")
		}
		req := panelNewRequest(t, cfg, "DELETE", path, nil, token)
		req.Header.Set("If-Match", `"`+strconv.FormatInt(revision, 10)+`"`)
		status, raw := panelDo(t, req)
		clear(raw)
		if status == 202 || status == 404 {
			return
		}
		if status != 409 {
			t.Fatalf("the test user was not deleted status=%d", status)
		}
		time.Sleep(400 * time.Millisecond)
	}
	t.Fatal("the test user was not deleted")
}

func panelStableUser(t *testing.T, cfg Config, token []byte, path string) (int, int64) {
	t.Helper()
	var previous int64
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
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
		if status == 404 {
			return 404, 0
		}
		if revision > 0 && revision == previous {
			return status, revision
		}
		previous = revision
		time.Sleep(400 * time.Millisecond)
	}
	return 200, previous
}

func panelSessionUp(name string) bool {
	out, err := exec.Command("occtl", "-n", "-j", "-s", "/var/lib/apadana/ocserv/occtl.sock", "show", "user", name).CombinedOutput()
	device, ok := panelSessionDevice(out, name)
	clear(out)
	return err == nil && ok && ocservDevice(device)
}

func panelHeld(name string) bool {
	body, err := os.ReadFile("/var/lib/apadana/ocserv/held")
	if err != nil {
		return false
	}
	defer clear(body)
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == name {
			return true
		}
	}
	return false
}

func panelWaitHeld(name string, want bool) bool {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if panelHeld(name) == want {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return panelHeld(name) == want
}

func panelWaitClosed(cmd *exec.Cmd, name string) (bool, bool) {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if !panelSessionUp(name) {
			time.Sleep(400 * time.Millisecond)
			if !panelSessionUp(name) {
				return true, panelAlive(cmd)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false, panelAlive(cmd)
}

func panelAdmit(t *testing.T, username string, password []byte, pin string, port int) bool {
	t.Helper()
	cmd := exec.Command("openconnect", "--protocol=anyconnect", "--user="+username, "--passwd-on-stdin", "--no-dtls", "--script=/bin/true", "--servercert", "pin-sha256:"+pin, "127.0.0.1:"+strconv.Itoa(port))
	var buf bytes.Buffer
	cmd.Stdin = bytes.NewReader(append(append([]byte(nil), password...), '\n'))
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatal("client did not start")
	}
	deadline := time.Now().Add(8 * time.Second)
	admitted := false
	for time.Now().Before(deadline) {
		if bytes.Contains(buf.Bytes(), password) {
			panelStopClient(cmd)
			clear(buf.Bytes())
			t.Fatal("the client output contained the login")
		}
		if bytes.Contains(buf.Bytes(), []byte("Configured as")) {
			admitted = true
			break
		}
		if !panelAlive(cmd) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	panelStopClient(cmd)
	clear(buf.Bytes())
	return admitted
}

func panelNetNames() map[string]struct{} {
	names := map[string]struct{}{}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return names
	}
	for _, entry := range entries {
		names[entry.Name()] = struct{}{}
	}
	return names
}

func panelNewTun(before map[string]struct{}) string {
	for name := range panelNetNames() {
		if _, seen := before[name]; seen {
			continue
		}
		if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "vpn") {
			return name
		}
	}
	return ""
}

func panelPushTun(iface string) bool {
	if len(iface) < 3 || len(iface) > 15 {
		return false
	}
	for i := 0; i < len(iface); i++ {
		c := iface[i]
		if c < 'a' || c > 'z' {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	if err = syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface); err != nil {
		return false
	}
	payload := bytes.Repeat([]byte{'x'}, 1000)
	sent := false
	for range 8 {
		if syscall.Sendto(fd, payload, 0, &syscall.SockaddrInet4{Port: 9, Addr: [4]byte{192, 0, 2, 1}}) == nil {
			sent = true
		}
	}
	return sent
}

func panelBound(kind string, port int, state string) bool {
	hexPort := strconv.FormatInt(int64(port), 16)
	for len(hexPort) < 4 {
		hexPort = "0" + hexPort
	}
	needle := ":" + strings.ToUpper(hexPort)
	for _, path := range []string{"/proc/net/" + kind, "/proc/net/" + kind + "6"} {
		text, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.ToUpper(string(text)), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 3 && strings.HasSuffix(fields[1], needle) && fields[3] == state && (strings.HasPrefix(fields[1], "00000000:") || strings.HasPrefix(fields[1], "00000000000000000000000000000000:")) {
				return true
			}
		}
	}
	return false
}
