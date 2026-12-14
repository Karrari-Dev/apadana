//go:build linux

package localipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func unixListener(t *testing.T) *net.UnixListener {
	t.Helper()
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal("synthetic Unix socket identity unavailable")
	}

	l, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "@apd-ipc-" + hex.EncodeToString(random[:])})
	if err != nil {
		t.Fatal("local Unix fixture listener unavailable")
	}
	if err := l.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		_ = l.Close()
		t.Fatal("cannot bound Unix fixture listener")
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}
func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	l := unixListener(t)
	client, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal("cannot dial local Unix fixture")
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := l.AcceptUnix()
	if err != nil {
		t.Fatal("cannot accept local Unix fixture")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, client
}

func TestLinuxUnixKernelPeerSnapshotAndFraming(t *testing.T) {
	a, b := unixPair(t)
	left, err := Wrap(a, uint32(os.Getuid()))
	if err != nil {
		t.Fatal("kernel-authenticated Unix peer rejected")
	}
	t.Cleanup(func() { _ = left.Close() })
	right, err := Wrap(b, uint32(os.Getuid()))
	if err != nil {
		t.Fatal("kernel-authenticated opposite Unix peer rejected")
	}
	t.Cleanup(func() { _ = right.Close() })
	ctx := testContext(t)
	for _, c := range []*Channel{left, right} {
		peer, err := c.Peer(ctx)
		if err != nil || peer.UID() != uint32(os.Getuid()) || peer.GID() != uint32(os.Getgid()) || peer.PID() != int32(os.Getpid()) {
			t.Fatal("SO_PEERCRED snapshot differs from actual process credentials")
		}
	}
	done := make(chan error, 1)
	go func() { done <- left.Send(ctx, []byte("synthetic-native-unix-frame")) }()
	got, err := right.Receive(ctx)
	if err != nil || string(got) != "synthetic-native-unix-frame" || <-done != nil {
		t.Fatal("authenticated real Unix framing failed")
	}
	clear(got)
}

func TestLinuxUnixWrongUIDDenialClosesOwnedConnection(t *testing.T) {
	server, client := unixPair(t)
	wrong := uint32(os.Getuid()) ^ 1
	if wrong == ^uint32(0) {
		wrong--
	}
	c, err := Wrap(server, wrong)
	if c != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("wrong expected UID was accepted")
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal("cannot bound denied fixture read")
	}
	var one [1]byte
	if n, err := client.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("Wrap failure did not close its supplied connection")
	}
}

func TestLinuxUnixInvalidAndNonStreamWrapFailClosed(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		if c, err := Wrap(nil, 0); c != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("nil Unix connection accepted")
		}
	})
	t.Run("invalid-uid", func(t *testing.T) {
		server, _ := unixPair(t)
		if c, err := Wrap(server, ^uint32(0)); c != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid startup UID accepted")
		}
	})
	t.Run("closed", func(t *testing.T) {
		server, _ := unixPair(t)
		_ = server.Close()
		if c, err := Wrap(server, uint32(os.Getuid())); c != nil || !errors.Is(err, ErrIO) {
			t.Fatal("closed Unix connection accepted or OS error exposed")
		}
	})
	t.Run("datagram", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal("local datagram-pair fixture unavailable")
		}
		f := os.NewFile(uintptr(fds[0]), "synthetic-unix-datagram")
		defer f.Close()
		defer unix.Close(fds[1])
		raw, err := net.FileConn(f)
		if err != nil {
			t.Fatal("datagram fixture descriptor unavailable")
		}
		defer raw.Close()
		conn, ok := raw.(*net.UnixConn)
		if !ok {
			t.Fatal("datagram fixture is not a Unix connection")
		}
		if c, err := Wrap(conn, uint32(os.Getuid())); c != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("non-stream Unix socket accepted for stream framing")
		}
	})
}

func TestLinuxUnixUnconnectedStreamAliasesDeniedAndClosed(t *testing.T) {
	for _, kind := range []string{"listener-alias", "unconnected-stream"} {
		t.Run(kind, func(t *testing.T) {
			var file *os.File
			if kind == "listener-alias" {
				listener := unixListener(t)
				var err error
				file, err = listener.File()
				if err != nil {
					t.Fatal("synthetic listener descriptor unavailable")
				}
			} else {
				fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal("synthetic unconnected stream descriptor unavailable")
				}
				file = os.NewFile(uintptr(fd), "synthetic-unconnected-stream")
			}
			defer file.Close()
			raw, err := net.FileConn(file)
			if err != nil {
				t.Fatal("synthetic unconnected stream alias unavailable")
			}
			defer raw.Close()
			conn, ok := raw.(*net.UnixConn)
			if !ok {
				t.Fatal("synthetic stream alias is not a Unix connection")
			}

			if channel, err := Wrap(conn, uint32(os.Getuid())); channel != nil || !errors.Is(err, ErrDenied) {
				t.Fatal("unconnected stream self-identity was accepted as a peer")
			}
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err == nil {
				t.Fatal("rejected unconnected stream alias was not closed by Wrap")
			}
		})
	}
}

func TestLinuxOtherUIDProcessHelper(t *testing.T) {
	if os.Getenv("APADANA_LOCALIPC_TEST_CHILD") != "1" {
		t.Skip("NOT_RUN: subprocess helper only")
	}
	conn, err := net.DialTimeout("unix", os.Getenv("APADANA_LOCALIPC_TEST_SOCKET"), 2*time.Second)
	if err != nil {
		t.Fatal("synthetic other-UID fixture cannot connect")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal("synthetic other-UID fixture cannot signal")
	}
	var one [1]byte
	if _, err := io.ReadFull(conn, one[:]); err != nil {
		t.Fatal("synthetic other-UID fixture cannot finish")
	}
}

func TestLinuxUnixActualOtherUIDProcessSnapshot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root required for real other-UID process fixture")
	}
	l := unixListener(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("synthetic process executable unavailable")
	}
	original, err := os.Open(executable)
	if err != nil {
		t.Fatal("synthetic process executable unreadable")
	}
	defer original.Close()

	copy, err := os.CreateTemp("", "apd-ipc-child-*")
	if err != nil {
		t.Fatal("synthetic child executable fixture unavailable")
	}
	path := copy.Name()
	defer os.Remove(path)
	if _, err := io.Copy(copy, original); err != nil {
		_ = copy.Close()
		t.Fatal("cannot copy synthetic test executable")
	}
	if err := copy.Chmod(0555); err != nil {
		_ = copy.Close()
		t.Fatal("cannot set synthetic executable permissions")
	}
	if err := copy.Close(); err != nil {
		t.Fatal("cannot close synthetic executable writer")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal("synthetic executable descriptor unavailable")
	}
	defer file.Close()
	cmd := exec.Command("/proc/self/fd/3", "-test.run=^TestLinuxOtherUIDProcessHelper$")
	cmd.ExtraFiles = []*os.File{file}
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "APADANA_LOCALIPC_TEST_CHILD=1", "APADANA_LOCALIPC_TEST_SOCKET=" + l.Addr().String()}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, NoSetGroups: false}}
	if err := cmd.Start(); err != nil {
		t.Skip("NOT_RUN: environment cannot start a synthetic different-UID executable")
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	conn, err := l.AcceptUnix()
	if err != nil {
		t.Fatal("different-UID synthetic process did not connect")
	}
	channel, err := Wrap(conn, 65534)
	if err != nil {
		t.Fatal("actual other-UID kernel peer rejected")
	}
	defer channel.Close()
	peer, err := channel.Peer(context.Background())
	if err != nil || peer.UID() != 65534 || peer.GID() != 65534 || peer.PID() != int32(cmd.Process.Pid) {
		t.Fatal("peer metadata came from a claim instead of the actual other-UID process")
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := io.ReadFull(conn, one[:]); err != nil {
		t.Fatal("different-UID synthetic process signal unavailable")
	}
	if _, err := conn.Write(one[:]); err != nil {
		t.Fatal("different-UID synthetic process cannot finish")
	}
	if err := cmd.Wait(); err != nil {
		waited = true
		t.Fatal("different-UID synthetic process failed")
	}
	waited = true
}
