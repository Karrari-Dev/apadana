package nodeagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func hungTools(t *testing.T, names ...string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	old := readTimeout
	readTimeout = 200 * time.Millisecond
	t.Cleanup(func() { readTimeout = old })
}

func within(t *testing.T, limit time.Duration, what string, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { run(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s was still waiting on a hung tool after %s", what, limit)
	}
}

func TestHungStatusToolsDoNotStallTheBeat(t *testing.T) {
	hungTools(t, "occtl", "wg", "systemctl")
	reads := newToolReads()
	var occtlErr, wgErr error
	within(t, 3*time.Second, "occtl read", func() {
		_, occtlErr = reads.output(context.Background(), "occtl", "-n", "-s", "/nonexistent", "--json", "show", "users")
	})
	if !errors.Is(occtlErr, errReadTimeout) {
		t.Fatalf("occtl: %v", occtlErr)
	}
	within(t, 3*time.Second, "wg read", func() {
		_, wgErr = reads.output(context.Background(), "wg", "show", "apnode0", "dump")
	})
	if !errors.Is(wgErr, errReadTimeout) {
		t.Fatalf("wg: %v", wgErr)
	}
	var status string
	within(t, 3*time.Second, "unit status", func() { status = hostmetricsUnit("apadana-node-wg") })
	if status != "unknown" {
		t.Fatalf("a hung systemctl reported %q, not unknown", status)
	}
	var ok bool
	within(t, 3*time.Second, "WireGuard live read", func() { _, ok = readWireGuardLive(newToolReads()) })
	if ok {
		t.Fatal("a hung wg was reported as a reliable WireGuard source")
	}
}
