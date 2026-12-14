//go:build linux

package localipc

import (
	"bytes"
	"context"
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

	"golang.org/x/sys/unix"
)

func TestLinuxSocketIdentityRejectsMetadataChangeAtSameCTime(t *testing.T) {
	before := unix.Stat_t{Dev: 7, Ino: 11, Mode: unix.S_IFSOCK | 0660, Uid: 0, Gid: 65534}
	before.Ctim = unix.Timespec{Sec: 100, Nsec: 0}
	identity := socketIdentityOf(before)
	for _, tc := range []struct {
		name   string
		change func(*unix.Stat_t)
	}{
		{"mode", func(s *unix.Stat_t) { s.Mode = unix.S_IFSOCK | 0666 }},
		{"uid", func(s *unix.Stat_t) { s.Uid = 65534 }},
		{"gid", func(s *unix.Stat_t) { s.Gid = 12345 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			after := before
			tc.change(&after)
			if after.Ctim != before.Ctim || after.Dev != before.Dev || after.Ino != before.Ino {
				t.Fatal("coarse-timestamp fixture changed inode/time")
			}
			if socketIdentityOf(after) == identity {
				t.Fatal("changed endpoint metadata was accepted at unchanged ctime")
			}
		})
	}
}

func socketProvisionedUIDDirectory(t *testing.T) string {
	t.Helper()
	configured := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")
	if configured == "" {
		return ""
	}
	const prefix = "/run/apadana-go-lab-uid-"
	slug := strings.TrimPrefix(configured, prefix)
	valid := strings.HasPrefix(configured, prefix) && filepath.Clean(configured) == configured && filepath.Dir(configured) == "/run" && len(slug) >= 1 && len(slug) <= 64
	for _, r := range slug {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			valid = false
		}
	}
	if !valid {
		t.Fatal("invalid provisioned UID fixture directory")
	}

	fd, err := socketParent(filepath.Join(configured, "fixture.test"))
	if err != nil {
		t.Fatal("provisioned UID fixture directory is unsafe")
	}
	var info unix.Stat_t
	statErr := unix.Fstat(fd, &info)
	_ = unix.Close(fd)
	if statErr != nil || info.Uid != 0 || info.Mode&07777 != 0755 {
		t.Fatal("provisioned UID fixture directory must be root0755")
	}
	return configured
}

func socketRootFixture(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: real root filesystem socket fixture required")
	}
	parent := socketProvisionedUIDDirectory(t)
	if parent == "" {
		parent = "/run"
	}
	dir, err := os.MkdirTemp(parent, "apd-ipc-")
	if err != nil {
		if parent != "/run" {
			t.Fatal("cannot create scoped synthetic socket fixture in provisioned directory")
		}
		t.Skip("NOT_RUN: root-safe /run fixture unavailable")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		_ = os.Remove(dir)
		t.Fatal("cannot provision root-safe synthetic socket parent")
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Error("synthetic socket parent cleanup failed")
		}
	})
	path := filepath.Join(dir, "endpoint.sock")
	if len(path) > 100 {
		t.Fatal("provisioned socket fixture path exceeds100 bytes")
	}
	return path
}
func socketListenerFixture(t *testing.T, path string) *Listener {
	t.Helper()
	l, err := Listen(path, 65534, 65534)
	if err != nil {
		t.Fatal("root filesystem listener fixture unavailable")
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestLinuxSocketRootPermissionsExistingAndOwnedCleanup(t *testing.T) {
	path := socketRootFixture(t)
	l := socketListenerFixture(t, path)
	var info unix.Stat_t
	if err := unix.Lstat(path, &info); err != nil || info.Uid != 0 || info.Gid != 65534 || info.Mode&07777 != 0660 || info.Mode&unix.S_IFMT != unix.S_IFSOCK {
		t.Fatal("endpoint is not exactly root:apiGID0660")
	}
	if duplicate, err := Listen(path, 65534, 65534); duplicate != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("existing socket was adopted or replaced")
	}
	var after unix.Stat_t
	if err := unix.Lstat(path, &after); err != nil || socketIdentityOf(info) != socketIdentityOf(after) {
		t.Fatal("rejected duplicate listener changed the existing endpoint")
	}
	copyListener := *l
	if copyListener.Close() != nil || l.Close() != nil {
		t.Fatal("copied listener Close was not idempotent")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("owned endpoint was not removed after Close")
	}
}

func TestLinuxSocketInvalidStartupAndUnprivilegedListener(t *testing.T) {
	for _, path := range []string{"relative.sock", "/run/../run/a.sock", "/run//a.sock", "/run/a.sock/", "/", "/" + strings.Repeat("a", 100), "/run/a\x00.sock"} {
		if l, err := Listen(path, 65534, 65534); l != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("noncanonical/unbounded socket path accepted")
		}
		if c, err := Dial(context.Background(), path); c != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("dial accepted a noncanonical/unbounded socket path")
		}
	}
	for _, uid := range []uint32{0, ^uint32(0)} {
		if l, err := Listen("/run/synthetic.sock", uid, 65534); l != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid API UID accepted")
		}
	}
	if os.Geteuid() != 0 {
		if l, err := Listen("/run/synthetic.sock", 65534, 65534); l != nil || !errors.Is(err, ErrDenied) {
			t.Fatal("non-root process created a root listener")
		}
	}
}

func TestLinuxSocketUnsafeParentAndSymlinkComponentsDenied(t *testing.T) {
	for _, kind := range []string{"writable-parent", "symlink-parent"} {
		t.Run(kind, func(t *testing.T) {
			path := socketRootFixture(t)
			parent := filepath.Dir(path)
			if kind == "writable-parent" {
				if err := os.Chmod(parent, 0770); err != nil {
					t.Fatal("cannot prepare synthetic unsafe parent")
				}
				t.Cleanup(func() { _ = os.Chmod(parent, 0755) })
			} else {
				alias := filepath.Join(parent, "alias")
				if err := os.Symlink(parent, alias); err != nil {
					t.Fatal("cannot prepare synthetic parent symlink")
				}
				t.Cleanup(func() { _ = os.Remove(alias) })
				path = filepath.Join(alias, "endpoint.sock")
			}
			if l, err := Listen(path, 65534, 65534); l != nil || !errors.Is(err, ErrDenied) {
				t.Fatal("unsafe parent or symlink component accepted")
			}
			if _, err := Dial(context.Background(), path); !errors.Is(err, ErrDenied) {
				t.Fatal("dial trusted an unsafe parent or symlink component")
			}
		})
	}
}

func TestLinuxSocketExistingRegularAndStaleEndpointPreserved(t *testing.T) {
	for _, kind := range []string{"regular", "stale-socket"} {
		t.Run(kind, func(t *testing.T) {
			path := socketRootFixture(t)
			if kind == "regular" {
				if err := os.WriteFile(path, []byte("owned-fixture"), 0600); err != nil {
					t.Fatal("cannot create private regular fixture")
				}
			} else {
				old, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
				if err != nil {
					t.Fatal("cannot create private stale socket fixture")
				}
				old.SetUnlinkOnClose(false)
				_ = old.Close()
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			var before, after unix.Stat_t
			if unix.Lstat(path, &before) != nil {
				t.Fatal("private existing endpoint missing")
			}
			if l, err := Listen(path, 65534, 65534); l != nil || !errors.Is(err, ErrDenied) {
				t.Fatal("existing regular/stale path was removed or adopted")
			}
			if unix.Lstat(path, &after) != nil || socketIdentityOf(before) != socketIdentityOf(after) {
				t.Fatal("rejected existing endpoint was modified")
			}
		})
	}
}

func TestLinuxSocketDialAuthenticatesRootAndRejectsChangedMetadata(t *testing.T) {
	t.Run("root-peer", func(t *testing.T) {
		path := socketRootFixture(t)
		l := socketListenerFixture(t, path)
		c, err := Dial(testContext(t), path)
		if err != nil {
			t.Fatal("root-owned endpoint did not dial")
		}
		defer c.Close()
		p, err := c.Peer(context.Background())
		if err != nil || p.UID() != 0 || p.PID() != int32(os.Getpid()) {
			t.Fatal("dial did not obtain actual root peer credentials")
		}
		if _, err := l.Accept(testContext(t)); !errors.Is(err, ErrDenied) {
			t.Fatal("listener accepted root as its distinct non-root API UID")
		}
	})
	for _, kind := range []string{"world-writable", "wrong-owner", "symlink-endpoint"} {
		t.Run(kind, func(t *testing.T) {
			path := socketRootFixture(t)
			l := socketListenerFixture(t, path)
			if kind == "world-writable" {
				if err := os.Chmod(path, 0666); err != nil {
					t.Fatal("cannot prepare changed endpoint mode")
				}
			} else if kind == "wrong-owner" {
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal("cannot prepare changed endpoint owner")
				}
			} else {
				backup := path + ".old"
				if err := os.Rename(path, backup); err != nil {
					t.Fatal("cannot move owned fixture endpoint")
				}
				t.Cleanup(func() { _ = os.Remove(backup) })
				if err := os.Symlink(backup, path); err != nil {
					t.Fatal("cannot create endpoint symlink fixture")
				}
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			if c, err := Dial(testContext(t), path); c != nil || !errors.Is(err, ErrDenied) {
				t.Fatal("dial trusted modified endpoint ownership/mode or a symlink")
			}
			if err := l.Close(); !errors.Is(err, ErrDenied) {
				t.Fatal("Close deleted an endpoint whose captured identity changed")
			}
		})
	}
}

func TestLinuxSocketClosePreservesReplacementAndUnsafeParent(t *testing.T) {
	for _, kind := range []string{"replacement", "unsafe-parent"} {
		t.Run(kind, func(t *testing.T) {
			path := socketRootFixture(t)
			l := socketListenerFixture(t, path)
			if kind == "replacement" {
				backup := path + ".old"
				if err := os.Rename(path, backup); err != nil {
					t.Fatal("cannot move owned fixture socket")
				}
				t.Cleanup(func() { _ = os.Remove(backup) })
				if err := os.WriteFile(path, []byte("do-not-unlink-replacement"), 0600); err != nil {
					t.Fatal("cannot create owned replacement fixture")
				}
			} else {
				if err := os.Chmod(filepath.Dir(path), 0770); err != nil {
					t.Fatal("cannot change private parent mode")
				}
				t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0755) })
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			if err := l.Close(); !errors.Is(err, ErrDenied) {
				t.Fatal("Close did not fail closed on replaced/unsafe endpoint")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("Close removed an unknown/replaced or unsafe-parent endpoint")
			}
			if kind == "replacement" {
				raw, err := os.ReadFile(path)
				if err != nil || string(raw) != "do-not-unlink-replacement" {
					t.Fatal("Close modified replacement contents")
				}
			}
		})
	}
}

func TestLinuxSocketPinnedDescriptorPermissionsIgnoreReplacementPath(t *testing.T) {
	path := socketRootFixture(t)
	l := socketListenerFixture(t, path)
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("cannot pin owned synthetic socket")
	}
	defer unix.Close(fd)
	backup := path + ".old"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal("cannot move owned synthetic socket")
	}
	t.Cleanup(func() { _ = os.Remove(backup) })
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal("cannot create synthetic replacement file")
	}
	t.Cleanup(func() { _ = os.Remove(path) })

	if err := chmodSocketViaProcFD(fd); err != nil {
		t.Fatal("verified procfs descriptor chmod failed")
	}
	var owned, replacement unix.Stat_t
	if unix.Fstat(fd, &owned) != nil || owned.Mode&unix.S_IFMT != unix.S_IFSOCK || owned.Mode&07777 != 0660 {
		t.Fatal("pinned socket permissions did not remain0660")
	}
	if unix.Lstat(path, &replacement) != nil || replacement.Mode&unix.S_IFMT != unix.S_IFREG || replacement.Mode&07777 != 0600 {
		t.Fatal("permission setup followed a replacement pathname")
	}
	if err := l.Close(); !errors.Is(err, ErrDenied) {
		t.Fatal("Close removed a replacement after descriptor-only chmod")
	}
}

func TestLinuxSocketAcceptCancellationReuseBusyAndClose(t *testing.T) {
	path := socketRootFixture(t)
	l := socketListenerFixture(t, path)
	ctx := testContext(t)
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := l.Accept(op); done <- err }()

	for {
		l.state.mu.Lock()
		started := l.state.accepting
		l.state.mu.Unlock()
		if started {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("accept fixture did not enter")
		default:
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := l.Accept(ctx); !errors.Is(err, ErrBusy) {
		t.Fatal("second accept queued")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("accept cancellation lost")
		}
	case <-ctx.Done():
		t.Fatal("accept survived cancellation")
	}

	c, err := Dial(ctx, path)
	if err != nil {
		t.Fatal("listener did not survive cancelled accept")
	}
	defer c.Close()
	if _, err := l.Accept(ctx); !errors.Is(err, ErrDenied) {
		t.Fatal("new accept did not perform its actual UID check")
	}
	go func() { _, err := l.Accept(ctx); done <- err }()
	if err := l.Close(); err != nil {
		t.Fatal("listener close failed")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrIO) {
			t.Fatal("closed accept returned incorrect result")
		}
	case <-ctx.Done():
		t.Fatal("accept survived Close")
	}
}

func TestLinuxFilesystemSocketClientHelper(t *testing.T) {
	if os.Getenv("APADANA_LOCALIPC_SOCKET_CHILD") != "1" {
		t.Skip("NOT_RUN: filesystem socket subprocess helper only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, os.Getenv("APADANA_LOCALIPC_TEST_SOCKET"))
	if err != nil {
		t.Fatal("synthetic API process cannot dial authenticated root peer")
	}
	defer c.Close()
	if err := c.Send(ctx, []byte("request")); err != nil {
		t.Fatal("synthetic API request failed")
	}
	got, err := c.Receive(ctx)
	if err != nil || !bytes.Equal(got, []byte("response")) {
		t.Fatal("synthetic API response failed")
	}
	clear(got)
}

func TestLinuxFilesystemSocketActualNonRootAPIExchange(t *testing.T) {
	path := socketRootFixture(t)
	l := socketListenerFixture(t, path)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("synthetic API fixture executable unavailable")
	}
	in, err := os.Open(executable)
	if err != nil {
		t.Fatal("cannot read synthetic API executable")
	}
	defer in.Close()
	execDir := filepath.Dir(path)
	if configured := socketProvisionedUIDDirectory(t); configured != "" {
		execDir = configured
	}
	out, err := os.CreateTemp(execDir, "api-child-*.test")
	if err != nil {
		t.Fatal("synthetic child executable fixture unavailable")
	}
	childPath := out.Name()
	t.Cleanup(func() { _ = os.Remove(childPath) })
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatal("cannot copy synthetic API fixture executable")
	}
	if err := out.Chmod(0555); err != nil {
		_ = out.Close()
		t.Fatal("cannot set synthetic API executable permissions")
	}
	if out.Close() != nil {
		t.Fatal("cannot close synthetic executable writer")
	}
	cmd := exec.Command(childPath, "-test.run=^TestLinuxFilesystemSocketClientHelper$")
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_LOCALIPC_SOCKET_CHILD=1", "APADANA_LOCALIPC_TEST_SOCKET=" + path}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := cmd.Start(); err != nil {
		t.Skip("NOT_RUN: environment cannot start real non-root API fixture")
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	acceptContext, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	c, err := l.Accept(acceptContext)
	if err != nil {
		t.Fatal("actual API UID was not accepted")
	}
	defer c.Close()
	peer, err := c.Peer(context.Background())
	if err != nil || peer.UID() != 65534 || peer.GID() != 65534 || peer.PID() != int32(cmd.Process.Pid) {
		t.Fatal("actual API peer differs from kernel identity")
	}
	got, err := c.Receive(testContext(t))
	if err != nil || !bytes.Equal(got, []byte("request")) {
		t.Fatal("actual API framed request failed")
	}
	clear(got)
	if err := c.Send(testContext(t), []byte("response")); err != nil {
		t.Fatal("actual API framed response failed")
	}
	if err := cmd.Wait(); err != nil {
		waited = true
		t.Fatal("actual non-root API fixture failed")
	}
	waited = true
}
