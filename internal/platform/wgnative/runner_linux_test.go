//go:build linux

package wgnative

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	for n, arg := range os.Args {
		if arg == "wgnative-helper" {
			processHelper(os.Args[n+1:])
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func processHelper(args []string) {
	if len(args) == 0 {
		os.Exit(90)
	}
	switch args[0] {
	case "ok":
		fmt.Print("ok\n")
	case "stdout_limit":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, maxOutput+1))
	case "stdout_exact":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, maxOutput))
	case "stderr_limit":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, maxStderr+1))
	case "fail":
		fmt.Fprint(os.Stderr, "synthetic-sensitive-key-must-not-escape")
		os.Exit(13)
	case "sleep":
		time.Sleep(20 * time.Second)
	case "marker":
		if err := os.WriteFile(args[1], []byte("started"), 0600); err != nil {
			os.Exit(99)
		}
	case "spawn":
		child := exec.Command(os.Args[0], "-test.run=^$", "--", "wgnative-helper", "sleep")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(91)
		}
		if err := os.WriteFile(args[1], []byte(strconv.Itoa(child.Process.Pid)), 0600); err != nil {
			os.Exit(92)
		}
		time.Sleep(20 * time.Second)
	case "fd":
		f := os.NewFile(3, "secret")
		if f == nil {
			os.Exit(93)
		}
		raw, err := io.ReadAll(io.LimitReader(f, 46))
		_ = f.Close()
		if err != nil || len(raw) != 45 || raw[44] != '\n' {
			os.Exit(94)
		}
		var expected [32]byte
		expected[0] = 3
		want := base64.StdEncoding.EncodeToString(expected[:])
		if string(raw[:44]) != want {
			os.Exit(95)
		}
		for _, s := range append(os.Args, os.Environ()...) {
			if strings.Contains(s, want) {
				os.Exit(96)
			}
		}
		for _, s := range os.Environ() {
			if strings.HasPrefix(s, "APADANA_PARENT_SECRET=") {
				os.Exit(97)
			}
		}
		fmt.Print("fd-ok\n")
	default:
		os.Exit(98)
	}
}

func helperArgs(mode string, rest ...string) []string {
	return append([]string{"-test.run=^$", "--", "wgnative-helper", mode}, rest...)
}

func TestLinuxRunnerSuccessAndSecretFD(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("APADANA_PARENT_SECRET", "synthetic-not-inherited")
	for _, tc := range []struct {
		name   string
		secret *[32]byte
		want   string
	}{{"ok", nil, "ok\n"}, {"fd", func() *[32]byte { k := key(3); return &k }(), "fd-ok\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runCommand(context.Background(), path, helperArgs(tc.name), tc.secret, nil)
			if err != nil || string(out) != tc.want {
				t.Fatalf("runner failed: %v", err)
			}
			wipe(out)
		})
	}
}

func TestLinuxRunnerLimitsAndSanitizedFailures(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("stdout_at_limit", func(t *testing.T) {
		out, err := runCommand(context.Background(), path, helperArgs("stdout_exact"), nil, nil)
		if err != nil || len(out) != maxOutput {
			t.Fatal("bounded stdout rejected")
		}
		wipe(out)
	})
	for _, tc := range []struct {
		name string
		want error
	}{{"stdout_limit", ErrOutputLimit}, {"stderr_limit", ErrOutputLimit}, {"fail", ErrNative}} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			out, err := runCommand(context.Background(), path, helperArgs(tc.name), nil, nil)
			if !errors.Is(err, tc.want) || out != nil {
				t.Fatalf("want %v got %v", tc.want, err)
			}
			if strings.Contains(err.Error(), "sensitive") {
				t.Fatal("sensitive stderr escaped")
			}
			if time.Since(start) > 3*time.Second {
				t.Fatal("runner exceeded bound")
			}
		})
	}
	if out, err := runCommand(context.Background(), "/path/that/does/not/exist", nil, nil, nil); !errors.Is(err, ErrNative) || out != nil {
		t.Fatal("start failure not sanitized")
	}
}

func TestLinuxRunnerDeadlineAndCancel(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("caller_deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := runCommand(ctx, path, helperArgs("sleep"), nil, nil); !errors.Is(err, ErrTimeout) {
			t.Fatal(err)
		}
		if time.Since(start) > time.Second {
			t.Fatal("deadline not bounded")
		}
	})
	t.Run("default_deadline", func(t *testing.T) {
		start := time.Now()
		if _, err := runCommand(context.Background(), path, helperArgs("sleep"), nil, nil); !errors.Is(err, ErrTimeout) {
			t.Fatal(err)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("default deadline not bounded")
		}
	})
	t.Run("cancel_before_start", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := runCommand(ctx, path, helperArgs("ok"), nil, nil); !errors.Is(err, ErrCanceled) {
			t.Fatal(err)
		}
	})
}

func TestLinuxRunnerTerminatesProcessGroup(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := runCommand(ctx, path, helperArgs("spawn", pidFile), nil, nil); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal("helper did not start descendant")
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err == nil {
			end := bytes.LastIndexByte(stat, ')')
			if end >= 0 && len(stat) > end+2 && stat[end+2] == 'Z' {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("same-group descendant is still executable after runner return")
}

func TestLinuxTrustedExecutableRejectsUnsafePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wg")
	if err := os.WriteFile(path, []byte("fixture"), 0777); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0777 {
		t.Fatal("unsafe mode fixture not established")
	}
	if err := trustedExecutable(path); err == nil {
		t.Fatal("unsafe executable accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := trustedExecutable(link); err == nil {
		t.Fatal("symlink executable accepted")
	}
}

func TestLinuxRunnerGuardDeniedBeforeStartAndNoSecretLeak(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "must-not-start")
	secret := key(3)
	checks := 0
	guard := func(context.Context) error { checks++; return errors.New("synthetic-secret-denial-detail") }
	out, err := runCommand(context.Background(), path, helperArgs("marker", marker), &secret, guard)
	if !errors.Is(err, ErrGuardDenied) || out != nil || checks != 1 {
		t.Fatalf("checks=%d err=%v", checks, err)
	}
	if strings.Contains(err.Error(), "synthetic") {
		t.Fatal("callback error escaped")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native child started despite guard denial")
	}
}

func TestLinuxRunnerGuardContextAndFDClosure(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	secret := key(3)
	deny := func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > childTimeout {
			t.Fatal("guard lacks bounded operation context")
		}
		return ErrGuardDenied
	}

	_, _ = runCommand(context.Background(), path, helperArgs("ok"), &secret, deny)
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 25; n++ {
		if _, err := runCommand(context.Background(), path, helperArgs("ok"), &secret, deny); !errors.Is(err, ErrGuardDenied) {
			t.Fatal(err)
		}
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("FD count before=%d after=%d", len(before), len(after))
	}
	checks := 0
	allow := func(context.Context) error { checks++; return nil }
	if out, err := runCommand(context.Background(), path, helperArgs("fd"), &secret, allow); err != nil || string(out) != "fd-ok\n" || checks != 1 {
		t.Fatalf("checks=%d err=%v", checks, err)
	}
}
