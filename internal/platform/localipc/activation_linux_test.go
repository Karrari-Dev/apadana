//go:build linux

package localipc

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func clearActivationTestEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "LISTEN_") {
			t.Setenv(key, "")
			if os.Unsetenv(key) != nil {
				t.Fatal("cannot isolate activation environment")
			}
		}
	}
}
func setActivationTestEnv(t *testing.T) {
	t.Helper()
	clearActivationTestEnv(t)
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", activationName)
}

func TestLinuxActivationAbsentHasNoDescriptorOrPathEffect(t *testing.T) {
	clearActivationTestEnv(t)
	listener, present, err := Activated("invalid path", 0, ^uint32(0))
	if listener != nil || present || err != nil {
		t.Fatal("absent activation did not remain an untouched no-op")
	}
}

func TestLinuxActivationMalformedEnvironmentNeverFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T)
	}{
		{"partial", func(t *testing.T) { os.Unsetenv("LISTEN_FDS") }},
		{"empty", func(t *testing.T) { t.Setenv("LISTEN_FDNAMES", "") }},
		{"wrong_pid", func(t *testing.T) { t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+1)) }},
		{"noncanonical_pid", func(t *testing.T) { t.Setenv("LISTEN_PID", "0"+strconv.Itoa(os.Getpid())) }},
		{"multiple_fds", func(t *testing.T) { t.Setenv("LISTEN_FDS", "2") }},
		{"noncanonical_fds", func(t *testing.T) { t.Setenv("LISTEN_FDS", "01") }},
		{"multiple_names", func(t *testing.T) { t.Setenv("LISTEN_FDNAMES", activationName+":other") }},
		{"unknown_variable", func(t *testing.T) { t.Setenv("LISTEN_UNTRUSTED", "1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setActivationTestEnv(t)
			tc.edit(t)
			listener, present, err := Activated("/run/synthetic-never-opened.sock", 65534, 65534)
			if listener != nil || !present || err != ErrInvalid {
				t.Fatal("malformed activation fell back or touched descriptor")
			}
		})
	}
}

func TestLinuxActivationInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		uid, gid   uint32
	}{
		{"relative", "relative.sock", 65534, 65534},
		{"root_api_uid", "/run/synthetic-never-opened.sock", 0, 65534},
		{"invalid_uid", "/run/synthetic-never-opened.sock", ^uint32(0), 65534},
		{"invalid_gid", "/run/synthetic-never-opened.sock", 65534, ^uint32(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setActivationTestEnv(t)
			listener, present, err := Activated(tc.path, tc.uid, tc.gid)
			if listener != nil || !present || err != ErrInvalid {
				t.Fatal("invalid trusted activation configuration accepted")
			}
		})
	}
}

func TestLinuxSocketActivationChildHelper(t *testing.T) {
	mode := os.Getenv("APADANA_ACTIVATION_TEST_MODE")
	if mode == "" {
		t.Skip("helper-only: selected by inherited-FD fixture")
	}
	path := os.Getenv("APADANA_ACTIVATION_TEST_PATH")
	if os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid())) != nil {
		t.Fatal("cannot set child activation PID")
	}
	trustedPath := path
	if mode == "wrong_path" {
		trustedPath = filepath.Join(filepath.Dir(path), "another.sock")
	}
	listener, present, err := Activated(trustedPath, 65534, 65534)
	if !present {
		t.Fatal("child lost activation environment")
	}
	if mode != "valid" && mode != "modified_after_adoption" {
		if listener != nil || !errors.Is(err, ErrDenied) {
			t.Fatal("invalid actual inherited descriptor/metadata was accepted")
		}
		return
	}
	if err != nil || listener == nil || listener.state == nil || !listener.state.managerOwned {
		t.Fatal("actual root manager listener was not adopted")
	}
	flags, err := unix.FcntlInt(uintptr(3), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("borrowed manager descriptor can leak into native exec")
	}
	if mode == "modified_after_adoption" {
		if os.Chmod(path, 0666) != nil {
			t.Fatal("cannot modify owned synthetic manager endpoint")
		}
	}
	if listener.Close() != nil {
		t.Fatal("manager-owned listener close failed")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("Close unlinked manager-owned endpoint")
	}
	if accept, err := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err != nil || accept != 1 {
		t.Fatal("Close destroyed original borrowed listening FD")
	}
	if mode == "valid" {
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal("manager socket stopped listening after clone Close")
		}
		if _, err = conn.Write([]byte("manager-retained")); err != nil {
			_ = conn.Close()
			t.Fatal("retained socket send failed")
		}
		_ = conn.Close()
	}
}

func activationTestExecutable(t *testing.T, path string) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("test executable unavailable")
	}
	in, err := os.Open(executable)
	if err != nil {
		t.Fatal("cannot read synthetic executable")
	}
	defer in.Close()
	dir := filepath.Dir(path)
	if configured := socketProvisionedUIDDirectory(t); configured != "" {
		dir = configured
	}
	out, err := os.CreateTemp(dir, "activation-child-*.test")
	if err != nil {
		t.Fatal("cannot create copied synthetic executable")
	}
	target := out.Name()
	t.Cleanup(func() { _ = os.Remove(target) })
	if _, err = io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatal("cannot copy synthetic executable")
	}
	if out.Chmod(0555) != nil {
		_ = out.Close()
		t.Fatal("cannot set synthetic executable mode")
	}
	if out.Close() != nil {
		t.Fatal("cannot close synthetic executable writer")
	}
	return target
}

func TestLinuxActivationActualInheritedDescriptorBoundary(t *testing.T) {
	for _, mode := range []string{"valid", "modified_after_adoption", "wrong_path", "wrong_mode", "wrong_group", "not_listening", "datagram", "regular_file", "unprivileged"} {
		t.Run(mode, func(t *testing.T) {
			path := socketRootFixture(t)
			var file *os.File
			var manager *net.UnixListener
			switch mode {
			case "regular_file":
				var err error
				file, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					t.Fatal("cannot prepare synthetic regular FD")
				}
			case "not_listening":
				fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal("cannot prepare synthetic Unix FD")
				}
				file = os.NewFile(uintptr(fd), "synthetic-unlistening")
				if unix.Bind(fd, &unix.SockaddrUnix{Name: path}) != nil {
					file.Close()
					t.Fatal("cannot bind synthetic non-listener")
				}
			case "datagram":
				conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
				if err != nil {
					t.Fatal("cannot prepare synthetic datagram")
				}
				t.Cleanup(func() { _ = conn.Close() })
				file, err = conn.File()
				if err != nil {
					t.Fatal("cannot duplicate synthetic datagram")
				}
			default:
				var err error
				manager, err = net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if err != nil {
					t.Fatal("cannot create synthetic manager listener")
				}
				manager.SetUnlinkOnClose(false)
				t.Cleanup(func() { _ = manager.Close() })
				file, err = manager.File()
				if err != nil {
					t.Fatal("cannot duplicate synthetic manager FD")
				}
			}
			t.Cleanup(func() { _ = file.Close(); _ = os.Remove(path) })
			if mode != "regular_file" {
				if os.Chown(path, 0, 65534) != nil || os.Chmod(path, 0660) != nil {
					t.Fatal("cannot provision synthetic manager metadata")
				}
			}
			if mode == "wrong_mode" {
				if os.Chmod(path, 0666) != nil {
					t.Fatal("cannot change synthetic endpoint mode")
				}
			}
			if mode == "wrong_group" {
				if os.Chown(path, 0, 0) != nil {
					t.Fatal("cannot change synthetic endpoint group")
				}
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal("test executable unavailable")
			}
			if mode == "unprivileged" {
				executable = activationTestExecutable(t, path)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestLinuxSocketActivationChildHelper$")
			cmd.Env = []string{"LANG=C", "LC_ALL=C", "LISTEN_FDS=1", "LISTEN_FDNAMES=" + activationName, "APADANA_ACTIVATION_TEST_MODE=" + mode, "APADANA_ACTIVATION_TEST_PATH=" + path}
			cmd.ExtraFiles = []*os.File{file}
			if mode == "unprivileged" {
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
			}
			if err := cmd.Start(); err != nil {
				t.Fatal("cannot start actual inherited-FD helper")
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal("actual inherited-FD boundary helper failed")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("activation or clone Close deleted manager endpoint")
			}
			if mode == "valid" {
				if err := manager.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal("cannot bound manager accept")
				}
				conn, err := manager.AcceptUnix()
				if err != nil {
					t.Fatal("original manager descriptor did not retain queued connection")
				}
				defer conn.Close()
				if conn.SetReadDeadline(time.Now().Add(time.Second)) != nil {
					t.Fatal("cannot bound synthetic manager read")
				}
				buf := make([]byte, len("manager-retained"))
				if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "manager-retained" {
					t.Fatal("original manager transport lost its data")
				}
			}
		})
	}
}
