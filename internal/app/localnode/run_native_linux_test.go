//go:build linux

package localnode

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"golang.org/x/sys/unix"
)

type runtimeNativeFixture struct {
	Interface     wgnative.Interface
	Pool          netip.Prefix
	ServerAddress netip.Addr
}

func readRuntimeNativeFixture(t *testing.T) runtimeNativeFixture {
	t.Helper()
	p := os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")
	if p == "" {
		t.Skip("NOT_RUN: isolated synthetic native fixture not configured")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native local-node role fixture requires actual root")
	}
	self, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		t.Fatal("fixture namespace identity")
	}
	init, err := os.Stat("/proc/1/ns/net")
	if err != nil {
		t.Fatal("initial namespace identity")
	}
	a, aok := self.Sys().(*syscall.Stat_t)
	b, bok := init.Sys().(*syscall.Stat_t)
	if !aok || !bok || a.Dev == b.Dev && a.Ino == b.Ino {
		t.Fatal("native role fixture must use separate network namespace")
	}
	mountSelf, err := os.Stat("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal("fixture mount identity")
	}
	mountInit, err := os.Stat("/proc/1/ns/mnt")
	if err != nil {
		t.Fatal("initial mount identity")
	}
	ms, msOK := mountSelf.Sys().(*syscall.Stat_t)
	mi, miOK := mountInit.Sys().(*syscall.Stat_t)
	var runFS unix.Statfs_t
	if !msOK || !miOK || ms.Dev == mi.Dev && ms.Ino == mi.Ino || unix.Statfs("/run", &runFS) != nil || runFS.Type != unix.TMPFS_MAGIC {
		t.Fatal("role fixture requires isolated mounts and private tmpfs /run")
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 4096 {
		t.Fatal("invalid synthetic fixture path")
	}
	for parent := filepath.Dir(p); ; parent = filepath.Dir(parent) {
		var st unix.Stat_t
		if unix.Lstat(parent, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			t.Fatal("unsafe synthetic fixture ancestor")
		}
		if parent == "/" {
			break
		}
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("private synthetic fixture unavailable")
	}
	f := os.NewFile(uintptr(fd), "synthetic-native-fixture")
	defer f.Close()
	var before, after unix.Stat_t
	safe := func(s unix.Stat_t) bool {
		return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&07777 == 0600 && s.Uid == 0 && s.Nlink == 1 && s.Size > 0 && s.Size <= 4096
	}
	if unix.Fstat(fd, &before) != nil || !safe(before) {
		t.Fatal("synthetic fixture must be root regular0600 single-link <=4096")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	defer clear(raw)
	if err != nil || len(raw) > 4096 || unix.Fstat(fd, &after) != nil || !safe(after) || !configSameFile(before, after) || after.Size != int64(len(raw)) {
		t.Fatal("synthetic fixture changed while reading")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	budget := 256
	if !uniqueJSONValue(d, 0, &budget) {
		t.Fatal("invalid synthetic fixture JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		t.Fatal("trailing synthetic fixture JSON")
	}
	var outer map[string]json.RawMessage
	if json.Unmarshal(raw, &outer) != nil {
		t.Fatal("synthetic fixture shape")
	}
	defer func() {
		for _, v := range outer {
			clear(v)
		}
	}()
	for key := range outer {
		switch key {
		case "Interface", "Peer", "PSK", "Pool", "ServerAddress", "ClientNamespace":
		default:
			t.Fatal("unknown synthetic fixture field")
		}
	}
	var cfg runtimeNativeFixture
	if json.Unmarshal(outer["Interface"], &cfg.Interface) != nil || json.Unmarshal(outer["Pool"], &cfg.Pool) != nil || json.Unmarshal(outer["ServerAddress"], &cfg.ServerAddress) != nil || !strings.HasPrefix(cfg.Interface.Name, "apdt") || cfg.Interface.Index <= 0 || cfg.Interface.PublicKey == ([32]byte{}) || !cfg.Pool.IsValid() || !cfg.ServerAddress.IsValid() {
		t.Fatal("invalid synthetic native interface identity")
	}
	return cfg
}

func runtimeProductBinary(t *testing.T) (string, [32]byte) {
	t.Helper()
	var zero [32]byte
	p := os.Getenv("APADANA_PANEL_TEST_BINARY")
	fixturePath := os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")
	privateDirectory := filepath.Dir(fixturePath)
	fixtureDirectory := filepath.Dir(privateDirectory)
	base := filepath.Base(fixtureDirectory)
	suffix := strings.TrimPrefix(base, "native-")
	validFixture := filepath.Dir(fixtureDirectory) == "/root/apadana-go-lab" && strings.HasPrefix(base, "native-") && len(suffix) >= 1 && len(suffix) <= 80
	for i, c := range suffix {
		alphanumeric := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alphanumeric && (i == 0 || c != '.' && c != '_' && c != '-') {
			validFixture = false
		}
	}
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || !validFixture || filepath.Base(privateDirectory) != "native-private" || filepath.Base(fixturePath) != "fixture.json" || p != filepath.Join(fixtureDirectory, "apadana-panel") {
		t.Fatal("required product binary must be the exact generated fixture executable")
	}
	for parent := filepath.Dir(p); ; parent = filepath.Dir(parent) {
		var s unix.Stat_t
		if unix.Lstat(parent, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR || s.Uid != 0 || s.Mode&0022 != 0 {
			t.Fatal("unsafe product binary ancestor")
		}
		if parent == "/" {
			break
		}
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("product binary unavailable")
	}
	file := os.NewFile(uintptr(fd), "synthetic-product-binary")
	defer file.Close()
	var before, after unix.Stat_t
	safe := func(s unix.Stat_t) bool {
		return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&0022 == 0 && s.Mode&0111 != 0 && s.Mode&07000 == 0 && s.Uid == 0 && s.Nlink == 1 && s.Size > 0 && s.Size <= 256<<20
	}
	if unix.Fstat(fd, &before) != nil || !safe(before) {
		t.Fatal("unsafe generated product executable")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, (256<<20)+1))
	if err != nil || n > 256<<20 || unix.Fstat(fd, &after) != nil || !safe(after) || !configSameFile(before, after) || n != after.Size {
		t.Fatal("product binary changed during provenance check")
	}
	copy(zero[:], h.Sum(nil))
	return p, zero
}

type runtimeProductOutput struct{ data []byte }

func (b *runtimeProductOutput) Write(p []byte) (int, error) {
	if len(p) > 4096-len(b.data) {
		return 0, io.ErrShortWrite
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
func runtimeProductCommand(ctx context.Context, binary string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/"}
	cmd.Dir = filepath.Dir(binary)
	cmd.WaitDelay = time.Second
	return cmd
}

func TestLocalNodeActualRuntimeFixture(t *testing.T) {
	fixture := readRuntimeNativeFixture(t)
	binary, productSHA := runtimeProductBinary(t)
	versionCtx, cancelVersion := context.WithTimeout(context.Background(), 3*time.Second)
	version := runtimeProductCommand(versionCtx, binary, "version")
	versionOut, versionErr := &runtimeProductOutput{}, &runtimeProductOutput{}
	version.Stdout, version.Stderr = versionOut, versionErr
	versionResult := version.Run()
	cancelVersion()
	defer clear(versionOut.data)
	defer clear(versionErr.data)
	if versionResult != nil || len(versionErr.data) != 0 || !bytes.HasPrefix(versionOut.data, []byte("apadana-panel 1.0.0 (")) || !bytes.HasSuffix(versionOut.data, []byte(")\n")) || bytes.Count(versionOut.data, []byte("\n")) != 1 {
		t.Fatal("new product executable version verification failed")
	}
	clear(versionOut.data)
	clear(versionErr.data)
	native, err := wgnative.New()
	if err != nil {
		t.Fatal("real native driver unavailable")
	}
	inspect, cancelInspect := context.WithTimeout(context.Background(), 10*time.Second)
	before, err := native.ReadCounters(inspect, fixture.Interface)
	cancelInspect()
	if err != nil || len(before) != 0 {
		t.Fatal("role fixture requires a healthy provisioned empty WireGuard interface")
	}

	dir, err := os.MkdirTemp("/run", "apd-node-")
	if err != nil {
		t.Fatal("private short runtime fixture directory")
	}
	if !strings.HasPrefix(dir, "/run/apd-node-") || filepath.Dir(dir) != "/run" {
		t.Fatal("unexpected generated fixture directory")
	}
	var roleExited <-chan struct{}
	preserve := false
	t.Cleanup(func() {
		if preserve || t.Failed() {
			t.Log("preserved generated fixture after failed product acceptance")
			return
		}
		if roleExited != nil {
			select {
			case <-roleExited:
			default:
				t.Log("preserved generated fixture: role still active")
				return
			}
		}
		_ = os.RemoveAll(dir)
	})
	cfg, err := parseConfig(configFixture(t))
	if err != nil {
		t.Fatal("synthetic public root config")
	}
	cfg.APIUID, cfg.APIGID = 65534, 65534
	cfg.SocketPath = filepath.Join(dir, "node.sock")
	cfg.JournalDirectory = filepath.Join(dir, "journal")
	cfg.Interfaces = []InterfaceConfig{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Name: fixture.Interface.Name, PublicKey: base64.StdEncoding.EncodeToString(fixture.Interface.PublicKey[:]), Pool: fixture.Pool.String(), ServerAddress: fixture.ServerAddress.String()}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal("public root config schema")
	}
	configPath := filepath.Join(dir, "config.json")
	if os.WriteFile(configPath, raw, 0600) != nil {
		clear(raw)
		t.Fatal("root-private fixture config")
	}
	clear(raw)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	result := make(chan error, 1)
	exited := make(chan struct{})
	roleExited = exited
	product := runtimeProductCommand(ctx, binary, "local-node", "--config", configPath)
	stdout, stderr := &runtimeProductOutput{}, &runtimeProductOutput{}
	product.Stdout, product.Stderr = stdout, stderr
	if err := product.Start(); err != nil {
		roleExited = nil
		t.Fatal("new product executable could not start")
	}
	go func() { result <- product.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = product.Process.Signal(syscall.SIGTERM)
		confirmed := false
		select {
		case <-exited:
			confirmed = true
		case <-time.After(5 * time.Second):
			preserve = true
			_ = product.Process.Kill()
			select {
			case <-exited:
				confirmed = true
			case <-time.After(2 * time.Second):
			}
			t.Error("product fixture did not drain within five seconds; preserved evidence")
		}
		if confirmed {
			clear(stdout.data)
			clear(stderr.data)
		}
	})
	readyDeadline := time.NewTimer(12 * time.Second)
	defer readyDeadline.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	ready := false
	for !ready {
		select {
		case <-result:
			t.Fatal("product role exited before listener readiness")
		case <-readyDeadline.C:
			t.Fatal("actual role listener readiness timeout")
		case <-poll.C:
			info, err := os.Lstat(cfg.SocketPath)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				t.Fatal("actual socket stat")
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 || stat.Uid != 0 || stat.Gid != 65534 {
				t.Fatal("actual socket owner/mode mismatch")
			}
			ready = true
		}
	}

	window := time.NewTimer(2200 * time.Millisecond)
	defer window.Stop()
	select {
	case <-result:
		t.Fatal("product role/sampler failed without API")
	case <-window.C:
	}
	duplicate, err := journal.Open(context.Background(), cfg.JournalDirectory, cfg.NodeID)
	if duplicate != nil {
		_ = duplicate.Close()
	}
	if err != journal.ErrLocked {
		t.Fatal("live role did not retain exclusive journal OS ownership")
	}
	if err := product.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal("product fixture SIGTERM unavailable")
	}
	select {
	case err := <-result:
		if err != nil || len(stdout.data) != 0 || len(stderr.data) != 0 {
			t.Fatal("product role did not exit cleanly after SIGTERM")
		}
	case <-time.After(5 * time.Second):
		preserve = true
		t.Fatal("product role did not drain within five seconds")
	}
	if _, err := os.Lstat(cfg.SocketPath); !os.IsNotExist(err) {
		t.Fatal("owned runtime socket survived shutdown")
	}
	reopened, err := journal.Open(context.Background(), cfg.JournalDirectory, cfg.NodeID)
	if err != nil {
		t.Fatal("role shutdown retained journal ownership")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal("reopened fixture journal cleanup")
	}
	inspect, cancelInspect = context.WithTimeout(context.Background(), 10*time.Second)
	after, err := native.ReadCounters(inspect, fixture.Interface)
	cancelInspect()
	if err != nil || len(after) != 0 {
		t.Fatal("runtime lifecycle changed native interface identity or peer inventory")
	}
	t.Logf("new product apadana-panel 1.0.0 sha256=%x: private config; root:api0660 socket; sampler without API; live journal lock; SIGTERM/clean exit; socket removed; journal reopened; native identity/empty peers unchanged", productSHA)
}
