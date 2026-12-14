//go:build linux

package panelapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/setupgate"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

const apiTransferBytes = 10 << 20

type apiNativeFixture struct {
	Interface       wgnative.Interface
	Pool            netip.Prefix
	ServerAddress   netip.Addr
	ClientNamespace string
}
type apiStage struct {
	Name, Status, Started, Finished string
	ElapsedMS                       int64
}
type apiStageLog struct {
	t          *testing.T
	path       string
	start      time.Time
	stages     []apiStage
	productSHA string
}

var apiExpectedStages = []string{
	"verified_product_and_fixture_setup", "nonroot_https_serve_root_offline",
	"real_setup_login_without_external_service", "http_create_persists_offline_desired",
	"root_role_reconnect_native_receipt_ack", "actual_http_export_tunnel_10MiB_each_direction_durable_accounting",
	"http_suspend_native_absence_terminal_accounting", "http_resume_same_identity_generation2",
	"http_two_phase_rekey_generation3_new_handshake_accounting", "http_delete_native_retired_and_final_accounting",
	"joined_product_role_shutdown",
}

func (s *apiStageLog) stage(name string, fn func()) {
	s.t.Helper()
	now := time.Now()
	s.stages = append(s.stages, apiStage{Name: name, Status: "RUNNING", Started: now.UTC().Format(time.RFC3339Nano)})
	i := len(s.stages) - 1
	s.t.Logf("product_api_stage=%s status=START elapsed_ms=%d", name, time.Since(s.start).Milliseconds())
	fn()
	s.stages[i].Status = "PASS"
	if s.t.Failed() {
		s.stages[i].Status = "FAIL"
	}
	s.stages[i].Finished = time.Now().UTC().Format(time.RFC3339Nano)
	s.stages[i].ElapsedMS = time.Since(now).Milliseconds()
	s.t.Logf("product_api_stage=%s status=%s stage_elapsed_ms=%d", name, s.stages[i].Status, s.stages[i].ElapsedMS)
}
func (s *apiStageLog) finish() {
	seen := make(map[string]bool, len(s.stages))
	for i := range s.stages {
		seen[s.stages[i].Name] = true
		if s.stages[i].Status == "RUNNING" {
			s.stages[i].Status = "FAIL"
			s.stages[i].Finished = time.Now().UTC().Format(time.RFC3339Nano)
		}
	}
	for _, name := range apiExpectedStages {
		if !seen[name] {
			s.stages = append(s.stages, apiStage{Name: name, Status: "NOT_RUN"})
		}
	}
	raw, err := json.Marshal(map[string]any{"scope": "same-product-api-WireGuard-scenario", "product_sha256": s.productSHA, "version": "1.0.0", "stages": s.stages, "failed": s.t.Failed(), "not_covered": []string{"UI usage projection NOT_IMPLEMENTED", "other protocols", "internet routing/NAT", "capacity/performance SLA", "installer", "systemd crash/restart"}})
	if err != nil || os.WriteFile(s.path, raw, 0600) != nil {
		s.t.Error("cannot persist private product API stage receipt")
	}
}

func apiFixtureGuard(t *testing.T) (apiNativeFixture, string, string, uint32, uint32) {
	t.Helper()
	p := os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")
	if p == "" {
		t.Skip("NOT_RUN: private same-product native fixture not configured")
	}
	if os.Geteuid() != 0 {
		t.Fatal("same-product scenario wrapper requires root")
	}
	for _, kind := range []string{"net", "mnt"} {
		a, e := os.Stat("/proc/self/ns/" + kind)
		b, e2 := os.Stat("/proc/1/ns/" + kind)
		if e != nil || e2 != nil {
			t.Fatal("cannot validate disposable namespace")
		}
		x, xok := a.Sys().(*syscall.Stat_t)
		y, yok := b.Sys().(*syscall.Stat_t)
		if !xok || !yok || x.Dev == y.Dev && x.Ino == y.Ino {
			t.Fatal("refusing host namespace product fixture")
		}
	}
	var fs unix.Statfs_t
	if unix.Statfs("/run", &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Fatal("private tmpfs /run required")
	}
	private := filepath.Dir(p)
	fixture := filepath.Dir(private)
	if !regexp.MustCompile(`^/root/apadana-go-lab/native-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`).MatchString(fixture) || p != filepath.Join(fixture, "native-private", "fixture.json") {
		t.Fatal("refusing unrelated native fixture path")
	}
	raw, err := privateFile(p, 4096)
	defer clear(raw)
	if err != nil || !strictJSON(raw, 4096) {
		t.Fatal("private synthetic native fixture unavailable")
	}
	var f apiNativeFixture
	if json.Unmarshal(raw, &f) != nil || f.Interface.Name != "apdt0" || f.Interface.Index < 1 || f.Interface.PublicKey == ([32]byte{}) || f.ClientNamespace != "apdgo-client" || f.Pool != netip.MustParsePrefix("10.41.0.0/24") || f.ServerAddress != netip.MustParseAddr("10.41.0.1") {
		t.Fatal("unexpected synthetic native fixture identity")
	}
	actual, err := net.InterfaceByName(f.Interface.Name)
	if err != nil || actual.Index != f.Interface.Index {
		t.Fatal("fixture native interface was replaced")
	}
	uid, err := strconv.ParseUint(os.Getenv("APADANA_PANEL_API_UID"), 10, 32)
	gid, e2 := strconv.ParseUint(os.Getenv("APADANA_PANEL_API_GID"), 10, 32)
	account, e3 := user.Lookup("apd_go_lab")
	if err != nil || e2 != nil || e3 != nil || uid == 0 || uid >= 1<<32-1 || gid >= 1<<32-1 || account.Uid != strconv.FormatUint(uid, 10) || account.Gid != strconv.FormatUint(gid, 10) {
		t.Fatal("existing synthetic non-root API account mismatch")
	}
	return f, fixture, private, uint32(uid), uint32(gid)
}

func apiCopyProduct(t *testing.T, fixture, dir string) (string, string) {
	t.Helper()
	source := os.Getenv("APADANA_PANEL_TEST_BINARY")
	want := os.Getenv("APADANA_PANEL_TEST_BINARY_SHA256")
	if source != filepath.Join(fixture, "apadana-panel") || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(want) {
		t.Fatal("exact verified product provenance required")
	}
	fd, err := unix.Open(source, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("verified product unavailable")
	}
	in := os.NewFile(uintptr(fd), "verified-product")
	defer in.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Nlink != 1 || before.Mode&0022 != 0 || before.Size < 1 || before.Size > 256<<20 {
		t.Fatal("unsafe product executable")
	}
	target := filepath.Join(dir, "apadana-panel")
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0555)
	if err != nil {
		t.Fatal("cannot create owned product copy")
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, (256<<20)+1))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || n != before.Size || unix.Fstat(fd, &after) != nil || !samePrivateFile(before, after) || hex.EncodeToString(h.Sum(nil)) != want {
		t.Fatal("product provenance changed during copy")
	}

	if os.Chmod(target, 0555) != nil {
		t.Fatal("cannot expose verified product as read-execute only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, target, "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/"}
	version, err := cmd.Output()
	defer clear(version)
	if err != nil || !bytes.HasPrefix(version, []byte("apadana-panel 1.0.0 (")) || !bytes.HasSuffix(version, []byte(")\n")) || bytes.Count(version, []byte("\n")) != 1 {
		t.Fatal("same product version is not1.0.0")
	}
	return target, want
}

func apiFixturePool(t *testing.T, ctx context.Context, fixture string) *pgxpool.Pool {
	t.Helper()
	file := os.Getenv("APADANA_NATIVE_TEST_DATABASE_URL_FILE")
	expected := os.Getenv("APADANA_PANEL_API_EXPECTED_DATABASE")
	if file != filepath.Join(fixture, "native-pg-dsn.txt") || !regexp.MustCompile(`^apadana_go_test_native_[0-9a-f]{16}$`).MatchString(expected) {
		t.Fatal("exact tagged private database receipt required")
	}
	raw, err := privateFile(file, 8192)
	defer clear(raw)
	if err != nil {
		t.Fatal("private synthetic DB DSN unavailable")
	}
	service, closeService, err := fixedPGService()
	if err != nil {
		t.Fatal("fixture cannot pin anonymous PG service")
	}
	defer closeService()
	config, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)) + " passfile=/dev/null " + service + " sslmode=disable")
	if err != nil || config.ConnConfig.Database != expected || config.ConnConfig.Host != filepath.Join(fixture, "pgsocket") || config.ConnConfig.Password != "" || config.ConnConfig.TLSConfig != nil || len(config.ConnConfig.Fallbacks) != 0 {
		t.Fatal("synthetic DB routing mismatch")
	}
	config.MaxConns = 4
	config.MinConns = 0
	config.ConnConfig.RuntimeParams = map[string]string{"search_path": "public", "timezone": "UTC", "application_name": "apadana-api-fixture-setup"}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal("tagged synthetic database unavailable")
	}
	t.Cleanup(pool.Close)
	var actual string
	var super bool
	if pool.QueryRow(ctx, `SELECT current_database(),rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&actual, &super) != nil || actual != expected || super {
		t.Fatal("refusing unrelated or superuser fixture database")
	}
	if postgres.Migrate(ctx, pool) != nil {
		t.Fatal("synthetic fixture migration setup failed")
	}

	for _, sql := range []string{`GRANT USAGE ON SCHEMA public TO apd_go_lab`, `GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO apd_go_lab`, `GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO apd_go_lab`} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal("synthetic API table/sequence grant failed")
		}
	}
	return pool
}

type apiProcess struct {
	cmd    *exec.Cmd
	done   chan error
	once   sync.Once
	log    *os.File
	joined atomic.Bool
}

func apiStartProduct(t *testing.T, ctx context.Context, binary, role, config, logPath, home string, uid, gid uint32) *apiProcess {
	t.Helper()
	if ctx == nil || ctx.Err() != nil {
		t.Fatal("product child start requires a live fixture context")
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("cannot create private product log")
	}

	cmd := exec.Command(binary, role, "--config", config)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + home}
	cmd.Dir = filepath.Dir(binary)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if uid != 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.WaitDelay = time.Second
	if cmd.Start() != nil {
		_ = logFile.Close()
		t.Fatal("cannot start same-product role child")
	}
	p := &apiProcess{cmd: cmd, done: make(chan error, 1), log: logFile}
	go func() {
		err := cmd.Wait()
		p.joined.Store(true)
		p.done <- err
	}()
	t.Cleanup(func() { p.stop(t) })
	return p
}
func (p *apiProcess) stop(t *testing.T) {
	t.Helper()
	p.once.Do(func() {
		select {
		case err := <-p.done:
			if err != nil {
				t.Error("owned product role exited unsuccessfully; see private role log")
			}
			_ = p.log.Close()
			return
		default:
		}
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-p.done:
			if err != nil {
				t.Error("owned product role did not shut down successfully; see private role log")
			}
		case <-time.After(10 * time.Second):
			t.Error("owned product role exceeded graceful shutdown budget")
			_ = p.cmd.Process.Kill()
			select {
			case <-p.done:
			case <-time.After(3 * time.Second):
				t.Error("owned product child did not reap")
			}
		}
		_ = p.log.Close()
	})
}

func apiSeedSetup(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	text, hash, err := setupgate.Token()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1) ON CONFLICT (id) DO UPDATE SET token_hash=EXCLUDED.token_hash`, hash[:]); err != nil {
		t.Fatal(err)
	}
	return text
}

func apiOwnedFile(t *testing.T, path string, raw []byte, uid, gid uint32) {
	t.Helper()
	if os.WriteFile(path, raw, 0600) != nil || os.Chown(path, int(uid), int(gid)) != nil {
		t.Fatal("cannot create owned synthetic private input")
	}
}
func apiJSONFile(t *testing.T, path string, v any, uid, gid uint32) {
	t.Helper()
	raw, e := json.Marshal(v)
	defer clear(raw)
	if e != nil {
		t.Fatal("cannot encode synthetic private input")
	}
	apiOwnedFile(t, path, raw, uid, gid)
}
func apiTLS(t *testing.T, dir string, uid, gid uint32) (string, string, *x509.CertPool) {
	t.Helper()
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("cannot generate fixture API TLS identity")
	}
	defer clear(key)
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		t.Fatal("cannot generate fixture TLS serial")
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "synthetic API native fixture"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if e != nil {
		t.Fatal("cannot sign fixture API certificate")
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	defer clear(private)
	if e != nil {
		t.Fatal("cannot encode fixture API key")
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(secret)
	certFile, keyFile := filepath.Join(dir, "api-cert.pem"), filepath.Join(dir, "api-key.pem")
	apiOwnedFile(t, certFile, cert, uid, gid)
	apiOwnedFile(t, keyFile, secret, uid, gid)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("cannot trust synthetic API TLS identity")
	}
	return certFile, keyFile, roots
}

type apiBrowser struct {
	t            *testing.T
	ctx          context.Context
	client       *http.Client
	origin, csrf string
}

func (b *apiBrowser) request(method, path string, body any, op string, revision int64, want int, out any) {
	b.t.Helper()
	var raw []byte
	var err error
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			b.t.Fatal("cannot encode API request")
		}
	}
	defer clear(raw)
	req, err := http.NewRequestWithContext(b.ctx, method, b.origin+path, bytes.NewReader(raw))
	if err != nil {
		b.t.Fatal("cannot build API request")
	}
	req.Header.Set("Origin", b.origin)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.csrf != "" {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	if op != "" {
		req.Header.Set("Idempotency-Key", op)
	}
	if revision > 0 {
		req.Header.Set("If-Match", fmt.Sprintf("\"%d\"", revision))
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal("same-product API request failed")
	}
	defer resp.Body.Close()
	response, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	defer clear(response)
	if err != nil || len(response) > 65536 {
		b.t.Fatal("invalid bounded API response")
	}
	if resp.StatusCode != want {
		b.t.Fatalf("API stage status mismatch: method=%s path=%s got=%d want=%d (private response not printed)", method, strings.Split(path, "?")[0], resp.StatusCode, want)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		b.t.Fatal("sensitive API response lacks no-store")
	}
	if out != nil && json.Unmarshal(response, out) != nil {
		b.t.Fatal("invalid API response JSON")
	}
}
func apiPoll(t *testing.T, ctx context.Context, limit time.Duration, description string, check func() bool) {
	t.Helper()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if check() {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("scenario expired while awaiting %s", description)
		case <-deadline.C:
			t.Fatalf("timed out awaiting %s", description)
		case <-tick.C:
		}
	}
}
func apiUUID(t *testing.T) string {
	t.Helper()
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		t.Fatal("cannot generate synthetic operation identity")
	}
	raw[6] = raw[6]&15 | 64
	raw[8] = raw[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
}

type apiUserResult struct {
	ID, Revision    int64
	DesiredRevision int64 `json:"desired_revision"`
	Accepted        bool
	Username        string
}

func apiExport(t *testing.T, b *apiBrowser, id int64, p postgres.WGPlacement, f apiNativeFixture) wireguard.ClientConfig {
	t.Helper()
	var export struct {
		Content   string `json:"content"`
		QRPayload string `json:"qr_payload"`
		NodeID    int64  `json:"node_id"`
	}
	b.request("GET", fmt.Sprintf("/api/v1/users/%d/wireguard/config?node_id=1", id), nil, "", 0, 200, &export)
	defer func() { export.Content = ""; export.QRPayload = "" }()
	if export.Content == "" || export.Content != export.QRPayload || export.NodeID != 1 {
		t.Fatal("private export response mismatch")
	}
	var c wireguard.ClientConfig
	section := ""
	seen := map[string]bool{}
	key := func(s string) [32]byte {
		var k [32]byte
		raw, e := base64.StdEncoding.Strict().DecodeString(s)
		defer clear(raw)
		if e != nil || len(raw) != 32 {
			t.Fatal("invalid private export key encoding")
		}
		copy(k[:], raw)
		return k
	}
	for _, line := range strings.Split(export.Content, "\n") {
		if line == "" {
			continue
		}
		if line == "[Interface]" || line == "[Peer]" {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, " = ")
		name := section + k
		if !ok || seen[name] {
			t.Fatal("noncanonical private export")
		}
		seen[name] = true
		switch name {
		case "[Interface]PrivateKey":
			c.Keys.PrivateKey = key(v)
		case "[Interface]Address":
			c.AddressIPv4, _ = netip.ParsePrefix(v)
		case "[Interface]DNS":
			for _, v := range strings.Split(v, ", ") {
				a, e := netip.ParseAddr(v)
				if e != nil {
					t.Fatal("invalid exported DNS")
				}
				c.DNS = append(c.DNS, a)
			}
		case "[Peer]PublicKey":
			c.ServerPublicKey = key(v)
		case "[Peer]PresharedKey":
			c.Keys.PresharedKey = key(v)
		case "[Peer]Endpoint":
			c.Endpoint = v
		case "[Peer]AllowedIPs":
			for _, v := range strings.Split(v, ", ") {
				p, e := netip.ParsePrefix(v)
				if e != nil {
					t.Fatal("invalid exported route")
				}
				c.AllowedIPs = append(c.AllowedIPs, p)
			}
		case "[Peer]PersistentKeepalive":
			n, e := strconv.ParseUint(v, 10, 16)
			if e != nil {
				t.Fatal("invalid exported keepalive")
			}
			c.PersistentKeepalive = uint16(n)
		default:
			t.Fatal("unexpected private export field")
		}
	}
	var e error
	c.Keys.PublicKey, e = wireguard.PublicFromPrivate(c.Keys.PrivateKey)
	canonical, e2 := wireguard.RenderClientConfig(c)
	defer clear(canonical)
	if e != nil || e2 != nil || string(canonical) != export.Content || c.Keys.PublicKey != p.PublicKey || c.AddressIPv4 != p.AddressIPv4 || c.ServerPublicKey != f.Interface.PublicKey || c.Endpoint != "192.0.2.1:51900" {
		c.Keys.Clear()
		t.Fatal("actual API export does not match applied native placement")
	}
	return c
}
func apiClientCommand(t *testing.T, ctx context.Context, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ip", append([]string{"netns", "exec", "apdgo-client"}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	if cmd.Run() != nil {
		t.Fatal("synthetic tunnel client configuration failed")
	}
}
func apiConfigureClient(t *testing.T, ctx context.Context, private string, c wireguard.ClientConfig) {
	t.Helper()
	keyFile, pskFile := filepath.Join(private, "api-client.key"), filepath.Join(private, "api-client.psk")
	key := []byte(base64.StdEncoding.EncodeToString(c.Keys.PrivateKey[:]) + "\n")
	psk := []byte(base64.StdEncoding.EncodeToString(c.Keys.PresharedKey[:]) + "\n")
	defer clear(key)
	defer clear(psk)
	apiOwnedFile(t, keyFile, key, 0, 0)
	apiOwnedFile(t, pskFile, psk, 0, 0)
	public := base64.StdEncoding.EncodeToString(c.ServerPublicKey[:])
	apiClientCommand(t, ctx, "/usr/bin/wg", "set", "apdtc0", "peer", public, "remove")
	apiClientCommand(t, ctx, "/usr/bin/wg", "set", "apdtc0", "private-key", keyFile, "peer", public, "preshared-key", pskFile, "endpoint", c.Endpoint, "allowed-ips", "10.41.0.1/32", "persistent-keepalive", "0")
	apiClientCommand(t, ctx, "/usr/sbin/ip", "address", "flush", "dev", "apdtc0")

	apiClientCommand(t, ctx, "/usr/sbin/ip", "address", "add", c.AddressIPv4.Addr().String()+"/24", "dev", "apdtc0")
}

func TestPanelAPITransferChild(t *testing.T) {
	if os.Getenv("APADANA_API_TRANSFER_CHILD") != "1" {
		t.Skip("NOT_RUN: controlled tunnel child only")
	}
	if os.Geteuid() != 0 || !regexp.MustCompile(`^10\.41\.0\.1:[0-9]{1,5}$`).MatchString(os.Getenv("APADANA_API_TRANSFER_TARGET")) {
		t.Fatal("invalid tunnel-only child target")
	}
	self, e := os.Stat("/proc/self/ns/net")
	client, e2 := os.Stat("/run/netns/apdgo-client")
	if e != nil || e2 != nil || !os.SameFile(self, client) {
		t.Fatal("transfer child is outside generated client namespace")
	}
	c, e := net.DialTimeout("tcp4", os.Getenv("APADANA_API_TRANSFER_TARGET"), 8*time.Second)
	if e != nil {
		t.Fatal("actual tunnel handshake/connect failed")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	upload := bytes.Repeat([]byte{0x5a}, apiTransferBytes)
	download := bytes.Repeat([]byte{0xa7}, apiTransferBytes)
	defer clear(upload)
	defer clear(download)
	if _, e = io.Copy(c, bytes.NewReader(upload)); e != nil {
		t.Fatal("actual tunnel upload failed")
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok || tcp.CloseWrite() != nil {
		t.Fatal("actual tunnel upload EOF failed")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(c, apiTransferBytes+1))
	want := sha256.Sum256(download)
	if e != nil || n != apiTransferBytes || !bytes.Equal(h.Sum(nil), want[:]) {
		t.Fatal("actual tunnel download byte/hash mismatch")
	}
}
func apiTransfer(t *testing.T, ctx context.Context, c wireguard.ClientConfig) {
	t.Helper()
	listener, e := net.Listen("tcp4", "10.41.0.1:0")
	if e != nil {
		t.Fatal("cannot listen on isolated server tunnel address")
	}
	defer listener.Close()
	serverDone := make(chan bool, 1)
	go func() {
		connection, e := listener.Accept()
		if e != nil {
			serverDone <- false
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(18 * time.Second))
		remote, _, _ := net.SplitHostPort(connection.RemoteAddr().String())
		if remote != c.AddressIPv4.Addr().String() {
			serverDone <- false
			return
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(connection, apiTransferBytes+1))
		upload := bytes.Repeat([]byte{0x5a}, apiTransferBytes)
		expected := sha256.Sum256(upload)
		clear(upload)
		if e != nil || n != apiTransferBytes || !bytes.Equal(h.Sum(nil), expected[:]) {
			serverDone <- false
			return
		}
		data := bytes.Repeat([]byte{0xa7}, apiTransferBytes)
		n, e = io.Copy(connection, bytes.NewReader(data))
		clear(data)
		serverDone <- e == nil && n == apiTransferBytes
	}()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal("cannot locate test-only transfer helper")
	}
	childctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childctx, "/usr/sbin/ip", "netns", "exec", "apdgo-client", exe, "-test.run=^TestPanelAPITransferChild$", "-test.timeout=21s")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "APADANA_API_TRANSFER_CHILD=1", "APADANA_API_TRANSFER_TARGET=" + listener.Addr().String()}
	if cmd.Run() != nil {
		t.Fatal("actual exported-credential tunnel transfer failed (private helper output suppressed)")
	}
	select {
	case ok := <-serverDone:
		if !ok {
			t.Fatal("actual tunnel upload/download mismatch")
		}
	case <-childctx.Done():
		t.Fatal("actual tunnel server transfer did not finish")
	}
}

func TestPanelAPISameProductBinaryEndToEnd(t *testing.T) {
	f, fixture, private, uid, gid := apiFixtureGuard(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	stages := &apiStageLog{t: t, path: filepath.Join(private, "api-product-stages.json"), start: time.Now()}
	t.Cleanup(stages.finish)
	t.Cleanup(func() {

		cleanup, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		public := base64.StdEncoding.EncodeToString(f.Interface.PublicKey[:])
		for _, args := range [][]string{{"/usr/bin/wg", "set", "apdtc0", "peer", public, "remove"}, {"/usr/bin/wg", "set", "apdtc0", "private-key", filepath.Join(private, "client.key"), "peer", public, "preshared-key", filepath.Join(private, "peer.psk"), "endpoint", "192.0.2.1:51900", "allowed-ips", "10.41.0.1/32", "persistent-keepalive", "0"}, {"/usr/sbin/ip", "address", "flush", "dev", "apdtc0"}, {"/usr/sbin/ip", "address", "add", "10.41.0.2/24", "dev", "apdtc0"}} {
			cmd := exec.CommandContext(cleanup, "/usr/sbin/ip", append([]string{"netns", "exec", "apdgo-client"}, args...)...)
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
			if cmd.Run() != nil {
				t.Error("generated tunnel client restoration failed")
				return
			}
		}
	})
	dir, e := os.MkdirTemp("/run", "apd-api-")
	if e != nil || os.Chmod(dir, 0755) != nil {
		t.Fatal("cannot create short disposable role path")
	}
	var apiChild, rootChild *apiProcess

	t.Cleanup(func() {
		if filepath.Dir(dir) != "/run" || !strings.HasPrefix(filepath.Base(dir), "apd-api-") {
			t.Error("unsafe fixture cleanup path")
			return
		}
		if apiChild != nil && !apiChild.joined.Load() || rootChild != nil && !rootChild.joined.Load() {
			t.Error("owned tmpfs fixture preserved because a product role is not confirmed joined")
			return
		}
		if os.RemoveAll(dir) != nil {
			t.Error("owned tmpfs fixture cleanup failed")
		}
	})
	apiDir, rootDir := filepath.Join(dir, "api"), filepath.Join(dir, "root")
	for _, d := range []string{apiDir, rootDir} {
		if os.Mkdir(d, 0700) != nil {
			t.Fatal("cannot create private role directory")
		}
	}
	if os.Chown(apiDir, int(uid), int(gid)) != nil {
		t.Fatal("cannot own API private fixture directory")
	}
	var binary string
	var pool *pgxpool.Pool
	var driver *wgnative.Driver
	var wg *postgres.WireGuardStore
	var browser *apiBrowser
	var apiConfig, rootConfig string
	stages.stage("verified_product_and_fixture_setup", func() {
		binary, stages.productSHA = apiCopyProduct(t, fixture, dir)
		pool = apiFixturePool(t, ctx, fixture)
		var err error
		driver, err = wgnative.New()
		if err != nil {
			t.Fatal("native fixture driver unavailable")
		}
		rows, err := driver.ReadCounters(ctx, f.Interface)
		if err != nil || len(rows) != 0 {
			t.Fatal("dedicated actual native interface must initially be peer-empty")
		}
		wg, err = postgres.NewWireGuardStore(pool)
		if err != nil {
			t.Fatal("cannot construct fixture metadata store")
		}
		us, err := users.NewStore(pool)
		if err != nil {
			t.Fatal("cannot construct fixture location store")
		}
		if pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if err := us.RegisterLocationTx(ctx, tx, users.Location{ID: 1, NodeID: testNode, Name: "Synthetic main node", Main: true}); err != nil {
				return err
			}
			return wg.RegisterInterfaceTx(ctx, tx, postgres.WGInterface{ID: testInterface, NodeID: testNode, Pool: f.Pool, ServerAddress: f.ServerAddress, PublicKey: f.Interface.PublicKey, Endpoint: "192.0.2.1:51900", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}})
		}) != nil {
			t.Fatal("synthetic domain metadata setup failed")
		}
		cert, key, roots := apiTLS(t, apiDir, uid, gid)
		var protocol [32]byte
		if _, err := rand.Read(protocol[:]); err != nil {
			t.Fatal("cannot generate synthetic protocol encryption key")
		}
		defer clear(protocol[:])
		protocolID := apiUUID(t)
		protocolFile := filepath.Join(apiDir, "protocol.json")
		apiJSONFile(t, protocolFile, map[string]any{"format_version": 1, "active_key_id": protocolID, "keys": []map[string]string{{"id": protocolID, "key_base64": base64.StdEncoding.EncodeToString(protocol[:])}}}, uid, gid)
		runtimeDir, journalDir := filepath.Join(apiDir, "runtime"), filepath.Join(rootDir, "journal")
		if os.Mkdir(runtimeDir, 0700) != nil || os.Chown(runtimeDir, int(uid), int(gid)) != nil || os.Mkdir(journalDir, 0700) != nil {
			t.Fatal("cannot create private role state directories")
		}
		port, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal("cannot choose isolated API port")
		}
		listen := port.Addr().String()
		_ = port.Close()
		origin := "https://" + listen
		jar, _ := cookiejar.New(nil)
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, MaxConnsPerHost: 4, DisableKeepAlives: false}
		t.Cleanup(transport.CloseIdleConnections)
		browser = &apiBrowser{t: t, ctx: ctx, origin: origin, client: &http.Client{Transport: transport, Jar: jar, Timeout: 22 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
		socket := filepath.Join(dir, "node.sock")
		apiConfig = filepath.Join(apiDir, "config.json")
		rootConfig = filepath.Join(rootDir, "config.json")
		apiJSONFile(t, apiConfig, map[string]any{"schema_version": 2, "node_id": testNode, "interface_id": testInterface, "origin": origin, "listen_address": listen, "tls_certificate_file": cert, "tls_private_key_file": key, "postgres": map[string]any{"socket_directory": "/run/postgresql", "database": os.Getenv("APADANA_PANEL_API_EXPECTED_DATABASE"), "user": "apd_go_lab", "max_conns": 8}, "local_node_socket": socket, "runtime_directory": runtimeDir, "secret_keyring_file": protocolFile}, uid, gid)
		apiJSONFile(t, rootConfig, map[string]any{"schema_version": 2, "node_id": testNode, "api_uid": uid, "api_gid": gid, "socket_path": socket, "journal_directory": journalDir, "namespace_id": apiUUID(t), "interfaces": []map[string]string{{"id": testInterface, "name": f.Interface.Name, "public_key": base64.StdEncoding.EncodeToString(f.Interface.PublicKey[:]), "pool": f.Pool.String(), "server_address": f.ServerAddress.String()}}}, 0, 0)
	})
	stages.stage("nonroot_https_serve_root_offline", func() {
		apiChild = apiStartProduct(t, ctx, binary, "serve", apiConfig, filepath.Join(private, "api-product-serve.log"), apiDir, uid, gid)
		apiPoll(t, ctx, 20*time.Second, "HTTPS readiness with root offline", func() bool {
			req, _ := http.NewRequestWithContext(ctx, "GET", browser.origin+"/api/v1/auth/status", nil)
			resp, e := browser.client.Do(req)
			if e != nil {
				return false
			}
			defer resp.Body.Close()
			return resp.StatusCode == 200
		})
		var auth struct {
			Setup bool `json:"setup_required"`
		}
		browser.request("GET", "/api/v1/auth/status", nil, "", 0, 200, &auth)
		if !auth.Setup {
			t.Fatal("fresh synthetic database unexpectedly has an admin")
		}
		browser.request("GET", "/api/v1/license/status", nil, "", 0, 404, nil)
	})
	stages.stage("real_setup_login_without_external_service", func() {
		var auth struct {
			CSRF string `json:"csrf_token"`
		}
		credentials := map[string]string{"username": "NativeApiAdmin", "password": "Synthetic-Native-API-Passphrase-827!", "token": apiSeedSetup(t, ctx, pool)}
		browser.request("POST", "/api/v1/auth/setup", credentials, "", 0, 201, &auth)
		if auth.CSRF == "" {
			t.Fatal("actual setup did not return CSRF")
		}
		browser.csrf = auth.CSRF
		browser.request("POST", "/api/v1/auth/logout", nil, "", 0, 204, nil)
		browser.csrf = ""
		browser.request("POST", "/api/v1/auth/login", credentials, "", 0, 200, &auth)
		if auth.CSRF == "" {
			t.Fatal("actual login did not return CSRF")
		}
		browser.csrf = auth.CSRF
		browser.request("GET", "/api/v1/auth/me", nil, "", 0, 200, nil)
	})
	var user apiUserResult
	var resource, peer, initialLifetime string
	var placement postgres.WGPlacement
	stages.stage("http_create_persists_offline_desired", func() {
		browser.request("POST", "/api/v1/users", map[string]any{"username": "NativeApiUser", "node_ids": []int64{1}, "wireguard_enabled": true, "openvpn_enabled": false, "anyconnect_enabled": false, "l2tp_ipsec_enabled": false, "connection_limit_mode": "unlimited", "expiry_type": "none", "is_active": true}, apiUUID(t), 0, 201, &user)
		if user.ID < 1 || user.Revision != 1 || !user.Accepted || user.DesiredRevision != 1 {
			t.Fatal("actual create response lacks accepted durable revision")
		}
		if pool.QueryRow(ctx, `SELECT u.resource_id::text,b.peer_resource_id::text FROM user_accounts u JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id WHERE u.id=$1 AND b.node_id=$2 AND b.is_current`, user.ID, testNode).Scan(&resource, &peer) != nil {
			t.Fatal("actual user/peer lineage was not persisted")
		}
		var e error
		placement, e = wg.Get(ctx, testNode, peer)
		if e != nil || placement.State != "pending" || placement.Generation != 1 {
			t.Fatal("offline create did not persist pending placement")
		}
		initialLifetime = placement.Command.ID
		var state string
		var attempts int
		if pool.QueryRow(ctx, `SELECT state,attempts FROM sync_commands WHERE id=$1`, placement.Command.ID).Scan(&state, &attempts) != nil || state != "queued" || attempts != 0 {
			t.Fatal("offline desired command was not preserved unclaimed")
		}
		rows, e := driver.ReadCounters(ctx, f.Interface)
		if e != nil || len(rows) != 0 {
			t.Fatal("root-offline create changed native state")
		}
	})
	waitPlacement := func(state string, generation int64) postgres.WGPlacement {
		t.Helper()
		var out postgres.WGPlacement
		apiPoll(t, ctx, 24*time.Second, "product worker placement "+state, func() bool {
			p, e := wg.Get(ctx, testNode, peer)
			if e != nil || p.State != state || p.Generation != generation {
				return false
			}
			rows, e := driver.ReadCounters(ctx, f.Interface)
			if e != nil {
				return false
			}
			if state == "active" {
				if len(rows) != 1 || rows[0].PublicKey != p.PublicKey {
					return false
				}
			} else if len(rows) != 0 {
				return false
			}
			out = p
			return true
		})
		return out
	}
	assertApplied := func(p postgres.WGPlacement) {
		t.Helper()
		var state string
		var digest []byte
		var committed bool
		_, want, err := command.Canonicalize(p.Command)
		defer clear(want)
		defer clear(digest)
		if err != nil || pool.QueryRow(ctx, `SELECT state,digest,completed_lease_token IS NOT NULL AND finished_at IS NOT NULL FROM sync_commands WHERE id=$1 AND node_id=$2 AND resource_id=$3 AND generation=$4 AND revision=$5`, p.Command.ID, testNode, peer, p.Command.Generation, p.Command.Revision).Scan(&state, &digest, &committed) != nil || state != "applied" || !committed || !bytes.Equal(digest, want) {
			t.Fatal("central matching command ACK was not committed by actual worker")
		}
	}
	stages.stage("root_role_reconnect_native_receipt_ack", func() {
		rootChild = apiStartProduct(t, ctx, binary, "local-node", rootConfig, filepath.Join(private, "api-product-local-node.log"), rootDir, 0, 0)
		placement = waitPlacement("active", 1)
		assertApplied(placement)
	})
	var original, current wireguard.ClientConfig
	defer original.Keys.Clear()
	defer func() { current.Keys.Clear() }()
	checkAccounting := func(p postgres.WGPlacement) {
		t.Helper()
		var wanted wgnative.PeerCounters
		apiPoll(t, ctx, 6*time.Second, "native handshake and transfer counters", func() bool {
			rows, e := driver.ReadCounters(ctx, f.Interface)
			if e != nil || len(rows) != 1 || rows[0].PublicKey != p.PublicKey {
				return false
			}
			wanted = rows[0]
			return !wanted.LastHandshake.IsZero() && wanted.ReceiveBytes >= apiTransferBytes && wanted.TransmitBytes >= apiTransferBytes
		})
		apiPoll(t, ctx, 12*time.Second, "durable accounting equals native cumulative bytes", func() bool {

			rows, e := driver.ReadCounters(ctx, f.Interface)
			if e != nil || len(rows) != 1 || rows[0].PublicKey != p.PublicKey {
				return false
			}
			wanted = rows[0]
			if wanted.LastHandshake.IsZero() || wanted.ReceiveBytes < apiTransferBytes || wanted.TransmitBytes < apiTransferBytes {
				return false
			}
			var up, down int64
			var terminal bool
			e = pool.QueryRow(ctx, `SELECT upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1 AND user_id=$2 AND node_id=$3 AND protocol='wireguard'`, p.Command.ID, resource, testNode).Scan(&up, &down, &terminal)
			return e == nil && !terminal && uint64(up) == wanted.ReceiveBytes && uint64(down) == wanted.TransmitBytes
		})
		t.Logf("actual_tunnel_payload_upload=%d actual_tunnel_payload_download=%d native_user_upload=%d native_user_download=%d generation=%d", apiTransferBytes, apiTransferBytes, wanted.ReceiveBytes, wanted.TransmitBytes, p.Generation)
		var up, down, sumUp, sumDown int64
		if pool.QueryRow(ctx, `SELECT t.upload_bytes,t.download_bytes,(SELECT sum(l.upload_bytes-l.baseline_upload_bytes) FROM accounting_lifetimes l WHERE l.user_id=t.user_id),(SELECT sum(l.download_bytes-l.baseline_download_bytes) FROM accounting_lifetimes l WHERE l.user_id=t.user_id) FROM accounting_user_totals t WHERE t.user_id=$1`, resource).Scan(&up, &down, &sumUp, &sumDown) != nil || up != sumUp || down != sumDown {
			t.Fatal("durable native lifetime totals were lost or double-counted")
		}
	}
	stages.stage("actual_http_export_tunnel_10MiB_each_direction_durable_accounting", func() {
		original = apiExport(t, browser, user.ID, placement, f)
		apiConfigureClient(t, ctx, private, original)
		apiTransfer(t, ctx, original)
		checkAccounting(placement)
	})
	stages.stage("http_suspend_native_absence_terminal_accounting", func() {
		browser.request("PATCH", fmt.Sprintf("/api/v1/users/%d", user.ID), map[string]bool{"is_active": false}, apiUUID(t), user.Revision, 202, &user)
		placement = waitPlacement("disabled", 1)
		assertApplied(placement)
		apiPoll(t, ctx, 10*time.Second, "terminal suspended lifetime", func() bool {
			var terminal bool
			return pool.QueryRow(ctx, `SELECT terminal FROM accounting_lifetimes WHERE lifetime=$1`, initialLifetime).Scan(&terminal) == nil && terminal
		})
	})
	stages.stage("http_resume_same_identity_generation2", func() {
		browser.request("PATCH", fmt.Sprintf("/api/v1/users/%d", user.ID), map[string]bool{"is_active": true}, apiUUID(t), user.Revision, 202, &user)
		placement = waitPlacement("active", 2)
		assertApplied(placement)
		current = apiExport(t, browser, user.ID, placement, f)
		if current.Keys != original.Keys || current.AddressIPv4 != original.AddressIPv4 || placement.PSKRef.Version != 2 || placement.PrivateRef.Version != 2 {
			t.Fatal("resume changed client identity or failed credential reference version fence")
		}
		apiConfigureClient(t, ctx, private, current)
		apiTransfer(t, ctx, current)
		checkAccounting(placement)
	})
	stages.stage("http_two_phase_rekey_generation3_new_handshake_accounting", func() {
		old := current
		defer old.Keys.Clear()
		browser.request("POST", fmt.Sprintf("/api/v1/users/%d/wireguard/rekey", user.ID), map[string]any{"node_id": 1, "expected_generation": placement.Generation, "expected_peer_revision": placement.Revision}, apiUUID(t), user.Revision, 202, &user)
		placement = waitPlacement("active", 3)
		assertApplied(placement)
		current.Keys.Clear()
		current = apiExport(t, browser, user.ID, placement, f)
		if current.AddressIPv4 != old.AddressIPv4 || current.Keys.PrivateKey == old.Keys.PrivateKey || current.Keys.PublicKey == old.Keys.PublicKey || current.Keys.PresharedKey == old.Keys.PresharedKey || placement.CredentialRevision != 2 {
			t.Fatal("rekey did not preserve address and replace complete client identity")
		}
		apiConfigureClient(t, ctx, private, current)
		apiTransfer(t, ctx, current)
		checkAccounting(placement)
	})
	stages.stage("http_delete_native_retired_and_final_accounting", func() {
		browser.request("DELETE", fmt.Sprintf("/api/v1/users/%d", user.ID), nil, apiUUID(t), user.Revision, 202, nil)
		placement = waitPlacement("retired", 3)
		assertApplied(placement)
		apiPoll(t, ctx, 12*time.Second, "all product lifetimes terminal and exactly credited", func() bool {
			var count, terminal int
			var up, down, sumUp, sumDown int64
			e := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE terminal),sum(upload_bytes-baseline_upload_bytes),sum(download_bytes-baseline_download_bytes) FROM accounting_lifetimes WHERE user_id=$1`, resource).Scan(&count, &terminal, &sumUp, &sumDown)
			if e != nil || count != 3 || terminal != count {
				return false
			}
			e = pool.QueryRow(ctx, `SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1`, resource).Scan(&up, &down)
			return e == nil && up == sumUp && down == sumDown && up >= 3*apiTransferBytes && down >= 3*apiTransferBytes
		})
	})
	stages.stage("joined_product_role_shutdown", func() { apiChild.stop(t); rootChild.stop(t) })
}
