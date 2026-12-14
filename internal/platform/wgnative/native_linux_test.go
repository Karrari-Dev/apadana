//go:build linux

package wgnative

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

type nativeFixture struct {
	Interface Interface
	Peer      Peer
	PSK       [32]byte
}

func TestNativeIsolatedPeerLifecycle(t *testing.T) {
	path := os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")
	if path == "" {
		t.Skip("separate private Linux network-namespace fixture not configured")
	}
	self, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Stat("/proc/1/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	a, aok := self.Sys().(*syscall.Stat_t)
	b, bok := init.Sys().(*syscall.Stat_t)
	if !aok || !bok || (a.Dev == b.Dev && a.Ino == b.Ino) {
		t.Fatal("native fixture must run in a separate network namespace")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal("private native fixture missing")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("native fixture must be regular0600")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 4096 {
		t.Fatal("invalid native fixture")
	}
	defer wipe(raw)
	var f nativeFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal("invalid native fixture JSON")
	}
	defer wipe(f.PSK[:])
	if len(f.Interface.Name) < 4 || f.Interface.Name[:4] != "apdt" {
		t.Fatal("native interface must have test-only prefix")
	}
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o, err := d.Observe(ctx, f.Interface, f.Peer, &f.PSK)
	if err != nil || o.Present || o.AddressInUse {
		t.Fatal("fixture target must initially be absent and unassigned")
	}
	if err := d.Ensure(ctx, f.Interface, f.Peer, f.PSK, allowTestMutation); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := d.Remove(cleanup, f.Interface, f.Peer.PublicKey, allowTestMutation); err != nil {
			t.Errorf("fixture cleanup failed: %v", err)
		}
	}()
	o, err = d.Observe(ctx, f.Interface, f.Peer, &f.PSK)
	if err != nil || !o.Present || !o.Matches {
		t.Fatal("native peer not verified")
	}
	if err := d.Ensure(ctx, f.Interface, f.Peer, f.PSK, allowTestMutation); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove(ctx, f.Interface, f.Peer.PublicKey, allowTestMutation); err != nil {
		t.Fatal(err)
	}
	o, err = d.Observe(ctx, f.Interface, f.Peer, nil)
	if err != nil || o.Present {
		t.Fatal("native removal not verified")
	}
	if err := d.Remove(ctx, f.Interface, f.Peer.PublicKey, allowTestMutation); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
