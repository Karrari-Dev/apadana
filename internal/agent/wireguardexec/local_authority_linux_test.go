//go:build linux

package wireguardexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
)

func localAuthorityUIDChild(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 65534 {
		t.Fatal("synthetic API process UID mismatch")
	}
	cfg := LocalAuthorityConfig{NodeID: node, APIUID: 65534, Journal: &journal.Store{}}
	if a, err := NewLocalAuthority(context.Background(), cfg); a != nil || err != ErrDenied {
		t.Fatal("actual non-root process constructed native authority")
	}
	conn, err := net.DialTimeout("unix", os.Getenv("APADANA_AUTHORITY_TEST_SOCKET"), 2*time.Second)
	if err != nil {
		t.Fatal("synthetic API Unix dial")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal("synthetic API ready signal")
	}
	var one [1]byte
	if _, err := conn.Read(one[:]); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal("synthetic API channel finish")
	}
}

func localAuthorityLinuxChannel(t *testing.T) (*localipc.Channel, *net.UnixConn) {
	t.Helper()
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("synthetic socket identity")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-authority-" + hex.EncodeToString(nonce[:])})
	if err != nil {
		t.Fatal("synthetic Unix listener")
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("test executable identity")
	}
	source, err := os.Open(executable)
	if err != nil {
		t.Fatal("test executable access")
	}
	defer source.Close()
	publicDirectory := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")
	if publicDirectory != "" && !localAuthorityUIDDirectory(publicDirectory) {
		t.Fatal("unsafe trusted synthetic executable directory")
	}
	copy, err := os.CreateTemp(publicDirectory, "apd-authority-child-*")
	if err != nil {
		t.Fatal("synthetic child file")
	}
	path := copy.Name()
	t.Cleanup(func() { _ = os.Remove(path) })
	if _, err = io.Copy(copy, source); err != nil {
		_ = copy.Close()
		t.Fatal("synthetic child copy")
	}
	if err = copy.Chmod(0555); err != nil {
		_ = copy.Close()
		t.Fatal("synthetic child executable mode")
	}
	if err = copy.Close(); err != nil {
		t.Fatal("synthetic executable close")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal("synthetic executable descriptor")
	}
	defer file.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	entry := "/proc/self/fd/3"
	if publicDirectory != "" {
		entry = path
	}
	cmd := exec.CommandContext(ctx, entry, "-test.run=^TestLocalAuthorityLinuxRootSessions$")
	if publicDirectory == "" {
		cmd.ExtraFiles = []*os.File{file}
	}
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_AUTHORITY_TEST_CHILD=1", "APADANA_AUTHORITY_TEST_SOCKET=" + listener.Addr().String()}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	cmd.WaitDelay = time.Second
	if err = cmd.Start(); err != nil {
		if publicDirectory == "" {
			t.Skipf("NOT_RUN: synthetic proc-fd UID executable start errno=%s", localAuthorityStartErrno(err))
		}
		t.Fatalf("NOT_RUN: synthetic credential-dropped API process start errno=%s", localAuthorityStartErrno(err))
	}
	var channel *localipc.Channel
	t.Cleanup(func() {
		if channel != nil {
			_ = channel.Close()
		}
		if err := cmd.Wait(); err != nil {
			t.Error("synthetic API helper did not exit cleanly")
		}
	})
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal("synthetic API process did not connect")
	}
	channel, err = localipc.Wrap(conn, 65534)
	if err != nil {
		_ = conn.Close()
		t.Fatal("real API UID wrap")
	}
	peer, err := channel.Peer(context.Background())
	if err != nil || peer.UID() != 65534 || peer.PID() != int32(cmd.Process.Pid) {
		t.Fatal("channel did not retain actual SO_PEERCRED")
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err = io.ReadFull(conn, one[:]); err != nil || one[0] != 1 {
		t.Fatal("synthetic API ready signal unavailable")
	}
	_ = conn.SetDeadline(time.Time{})
	return channel, conn
}

func localAuthorityUIDDirectory(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != "/run" || !strings.HasPrefix(filepath.Base(path), "apadana-go-lab-uid-") || len(filepath.Base(path)) > 100 {
		return false
	}
	for _, c := range strings.TrimPrefix(filepath.Base(path), "apadana-go-lab-uid-") {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	if filepath.Base(path) == "apadana-go-lab-uid-" {
		return false
	}
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0001 == 0 {
			return false
		}
		if p == path && info.Mode().Perm() != 0755 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}

func localAuthorityStartErrno(err error) string {
	for _, item := range []struct {
		err  error
		name string
	}{{syscall.EACCES, "EACCES"}, {syscall.EPERM, "EPERM"}, {syscall.ENOENT, "ENOENT"}, {syscall.ENOEXEC, "ENOEXEC"}, {syscall.ETXTBSY, "ETXTBSY"}, {syscall.EMFILE, "EMFILE"}, {syscall.ENFILE, "ENFILE"}, {syscall.ENOSYS, "ENOSYS"}} {
		if errors.Is(err, item.err) {
			return item.name
		}
	}
	return "OTHER"
}

func TestLocalAuthorityLinuxRootSessions(t *testing.T) {
	if os.Getenv("APADANA_AUTHORITY_TEST_CHILD") == "1" {
		localAuthorityUIDChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: real root and different-UID Unix peer fixture required")
	}
	f := newLocalAuthorityFixture(t)
	cfg := LocalAuthorityConfig{NodeID: node, APIUID: 65534, Journal: f.store}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, err := NewLocalAuthority(ctx, cfg)
	if err != nil {
		t.Fatal("real root authority startup")
	}
	t.Cleanup(func() { _ = a.Close() })
	channel, _ := localAuthorityLinuxChannel(t)
	s, err := a.OpenSession(ctx, channel)
	if err != nil || !commandUUIDv4(s.ID()) {
		t.Fatal("actual UID session did not receive fresh UUIDv4")
	}
	other, _ := localAuthorityLinuxChannel(t)
	if busy, err := a.OpenSession(ctx, other); busy != nil || err != ErrBusy || other.Check(ctx) != nil {
		t.Fatal("Busy closed caller-owned incoming channel")
	}
	if err := s.Heartbeat(ctx, s.ID(), 1, s.Epoch()); err != nil {
		t.Fatal("actual heartbeat")
	}
	p, err := a.Acquire(ctx, mustLocalSessionCaller(t, s), intent(t, 1, 1, 1, "ensure"))
	if err != nil {
		t.Fatal("actual root scoped permit")
	}
	defer p.close()
	localAuthorityCheckPermit(t, p, "ensure", true)
	if err = s.Close(); err != nil || channel.Check(ctx) == nil {
		t.Fatal("session did not close owned channel")
	}
	localAuthorityCheckPermit(t, p, "ensure", false)
	fresh, err := a.OpenSession(ctx, other)
	if err != nil || fresh.ID() == s.ID() || !commandUUIDv4(fresh.ID()) {
		t.Fatal("replacement session nonce reused")
	}
	if err = s.Close(); err != nil || other.Check(ctx) != nil {
		t.Fatal("stale Close affected replacement channel")
	}
	if err := fresh.Heartbeat(ctx, fresh.ID(), 1, fresh.Epoch()); err != nil {
		t.Fatal("fresh heartbeat")
	}
	if err = a.Close(); err != nil || other.Check(ctx) == nil {
		t.Fatal("authority did not close owned channel")
	}
	if _, err = f.store.ReadClockFloor(ctx); err != nil {
		t.Fatal("authority closed shared journal")
	}
}

func commandUUIDv4(id string) bool {
	return len(id) == 36 && id[14] == '4' && (id[19] == '8' || id[19] == '9' || id[19] == 'a' || id[19] == 'b')
}
func mustLocalSessionCaller(t *testing.T, s *LocalSession) VerifiedCaller {
	t.Helper()
	c, err := s.Caller(context.Background())
	if err != nil {
		t.Fatal("actual session caller unavailable")
	}
	return c
}

func TestLocalAuthorityLinuxForeignUIDAndStoredFloorStartup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: actual root authority constructor required")
	}
	f := newLocalAuthorityFixture(t)
	cfg := LocalAuthorityConfig{NodeID: node, APIUID: 65534, Journal: f.store}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, err := NewLocalAuthority(ctx, cfg)
	if err != nil {
		t.Fatal("initial real authority")
	}
	defer a.Close()
	var nonce [12]byte
	_, _ = rand.Read(nonce[:])
	l, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-authority-foreign-" + hex.EncodeToString(nonce[:])})
	if err != nil {
		t.Fatal("foreign socket fixture")
	}
	defer l.Close()
	_ = l.SetDeadline(time.Now().Add(time.Second))
	client, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal("foreign root peer dial")
	}
	defer client.Close()
	server, err := l.AcceptUnix()
	if err != nil {
		t.Fatal("foreign root accept")
	}
	foreign, err := localipc.Wrap(server, 0)
	if err != nil {
		t.Fatal("foreign root wrap")
	}
	defer foreign.Close()
	if s, err := a.OpenSession(ctx, foreign); s != nil || err != ErrDenied {
		t.Fatal("foreign actual root UID accepted as configured API UID")
	}
	if _, err := a.ObserveClock(ctx); err != nil {
		t.Fatal("durable operational clock")
	}
	_ = a.Close()
	resumed, err := NewLocalAuthority(ctx, cfg)
	if err != nil {
		t.Fatal("concrete clock failed authenticated floor restart")
	}
	_ = resumed.Close()

	wrongCfg := cfg
	wrongCfg.NodeID = "99999999-9999-4999-8999-999999999999"
	if wrong, e := NewLocalAuthority(ctx, wrongCfg); wrong != nil || e != ErrStorage {
		t.Fatal("foreign journal node accepted")
	}
	_ = f.store.Close()
	if closed, err := NewLocalAuthority(ctx, cfg); closed != nil || err != ErrStorage {
		t.Fatal("closed durable store became empty authority floor")
	}
}
