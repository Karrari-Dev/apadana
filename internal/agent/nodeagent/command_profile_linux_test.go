//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCommandCost400(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	r, list := newRealRig(t, 400)
	ctx := context.Background()
	measure := func(what string, run func() error) {
		t.Helper()
		_ = os.Remove(filepath.Join(r.root, "exec.log"))
		start := time.Now()
		if err := run(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		took := time.Since(start)
		log, _ := os.ReadFile(filepath.Join(r.root, "exec.log"))
		t.Logf("%s: %v, %d execs\n%s", what, took, strings.Count(string(log), "\n"), execSummary(string(log)))
	}
	account := list[200]
	account.MaxConnections = 1
	measure("cap 2->1", func() error { return applyOneAccount(ctx, &r.cfg, account) })
	account.MaxConnections = 3
	measure("cap 1->3", func() error { return applyOneAccount(ctx, &r.cfg, account) })
	fresh := rigAccount("znew", 1)
	measure("add", func() error { return applyOneAccount(ctx, &r.cfg, fresh) })
	measure("delete", func() error { return dropUser(ctx, &r.cfg, "znew", "") })
}

func BenchmarkCapEdit400(b *testing.B) {
	r, list := newRealRig(b, 400)
	account := list[200]
	b.ResetTimer()
	for i := range b.N {
		account.MaxConnections = 1 + i%3
		if err := applyOneAccount(context.Background(), &r.cfg, account); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAddDelete400(b *testing.B) {
	r, _ := newRealRig(b, 400)
	fresh := rigAccount("znew", 1)
	b.ResetTimer()
	for range b.N {
		if err := applyOneAccount(context.Background(), &r.cfg, fresh); err != nil {
			b.Fatal(err)
		}
		if err := dropUser(context.Background(), &r.cfg, "znew", ""); err != nil {
			b.Fatal(err)
		}
	}
}
