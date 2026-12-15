package openvpn

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradePreservesPortAndCustomTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.conf")
	legacy := "port 42000\nproto tcp-server\nkeepalive 10 30\nverb 2\n"
	want := "port 42000\nproto tcp-server\n" + ManagedSessionTimers + "verb 2\n"
	var restarts int
	restart := func() error { restarts++; return nil }
	for _, tc := range []struct{ input, output string }{
		{legacy, want},
		{want, want},
		{"port 42000\nkeepalive 10 60\nverb 2\n", "port 42000\nkeepalive 10 60\nverb 2\n"},
		{legacy + "push \"ping-restart 99\"\n", legacy + "push \"ping-restart 99\"\n"},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := UpgradeManagedSessionTimers(path, restart); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(path)
		if err != nil || string(body) != tc.output {
			t.Fatalf("stored %q, want %q: %v", body, tc.output, err)
		}
	}
	if restarts != 1 {
		t.Fatalf("restart count %d, want 1", restarts)
	}
}

func TestUpgradeRestoresOldTimeoutWhenListenerCannotRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.conf")
	legacy := "proto udp\nkeepalive 10 30\n"
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("listener restart failed")
	var restarts int
	err := UpgradeManagedSessionTimers(path, func() error {
		restarts++
		if restarts == 1 {
			return failed
		}
		return nil
	})
	body, readErr := os.ReadFile(path)
	if !errors.Is(err, failed) || readErr != nil || string(body) != legacy || restarts != 2 {
		t.Fatalf("upgrade=%v read=%v restarts=%d", err, readErr, restarts)
	}
}
