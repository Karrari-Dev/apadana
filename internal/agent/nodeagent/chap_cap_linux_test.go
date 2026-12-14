//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCapEditRewritesChapOnlyWhenTheGateMoves(t *testing.T) {
	r, list := newRealRig(t, 6)
	ctx := context.Background()
	enforcePass(ctx, 0)
	enforcePass(ctx, 0)
	live := filepath.Join(stateDir, "wireguard", "live", "u0002")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "slot"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enforcePass(ctx, 0)
	old := time.Unix(1_000_000_000, 0)
	writes := func() int {
		n := 0
		for _, path := range []string{nodeChapCopy, nodeChapPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !info.ModTime().Equal(old) {
				n++
			}
			_ = os.Chtimes(path, old, old)
		}
		return n
	}
	writes()
	capTo := func(name string, cap int) {
		next := make([]desiredAccount, 0, len(list))
		for _, item := range list {
			if item.Username == name {
				item.MaxConnections = cap
			}
			next = append(next, item)
		}
		list = next
		applyFast(ctx, list)
		for _, item := range list {
			if item.Username == name {
				if err := applyOneAccount(ctx, &r.cfg, item); err != nil {
					t.Fatal(err)
				}
			}
		}
		enforcePass(ctx, 0)
		enforcePass(ctx, 0)
	}
	capTo("u0001", 1)
	quiet := writes()
	capTo("u0001", 3)
	quietBack := writes()
	capTo("u0002", 1)
	gated := writes()
	capTo("u0002", 3)
	opened := writes()
	t.Logf("chap file writes: no-session user cap 2->1 %d, 1->3 %d; user with one session cap 2->1 %d, 1->3 %d", quiet, quietBack, gated, opened)
	if quiet != 0 || quietBack != 0 || gated != 2 || opened != 2 {
		t.Fatalf("writes %d %d %d %d, want 0 0 2 2", quiet, quietBack, gated, opened)
	}
}
