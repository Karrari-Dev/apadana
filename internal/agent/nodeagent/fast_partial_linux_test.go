//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPartialHeartbeatTouchesOnlyListedUsers(t *testing.T) {
	r, list := newRealRig(t, 40)
	ctx := context.Background()
	_ = syncAccounts(ctx, r.cfg, list, nodeAddress)
	applyFastWith(ctx, nil, list, false)
	before := snapshotHeld()
	cut := list[1]
	cut.Open = false
	r.clearExecs()
	applyFastWith(ctx, newToolReads(), []desiredAccount{cut}, true)
	held := snapshotHeld()
	if len(held) != len(list) {
		t.Fatalf("a partial heartbeat changed the held set: %d of %d", len(held), len(list))
	}
	for _, account := range list {
		if account.Username == cut.Username {
			continue
		}
		if !held[account.Username].Open || held[account.Username].SpeedKbps != before[account.Username].SpeedKbps {
			t.Fatalf("a partial heartbeat changed unlisted user %s", account.Username)
		}
	}
	if held[cut.Username].Open {
		t.Fatal("the listed user was not closed")
	}
	killed := false
	for _, line := range r.execs(t) {
		for _, account := range list {
			if account.Username != cut.Username && strings.Contains(line, " "+account.Username+" ") || account.Username != cut.Username && strings.HasSuffix(line, " "+account.Username) {
				t.Fatalf("a partial heartbeat ran a tool on unlisted user %s: %s", account.Username, line)
			}
		}
		if strings.Contains(line, cut.Username) {
			killed = true
		}
	}
	if !killed {
		t.Fatal("the closed user's sessions were not ended")
	}
	heldFile := filepath.Join(stateDir, "held.json")
	info, err := os.Stat(heldFile)
	if err != nil {
		t.Fatal(err)
	}
	applyFastWith(ctx, newToolReads(), []desiredAccount{}, true)
	after, err := os.Stat(heldFile)
	if err != nil || !after.ModTime().Equal(info.ModTime()) {
		t.Fatal("an empty partial heartbeat rewrote the held file")
	}
	if len(snapshotHeld()) != len(list) {
		t.Fatal("an empty partial heartbeat dropped held users")
	}
}

func BenchmarkHeartbeatFull400(b *testing.B) {
	r, list := newRealRig(b, 400)
	ctx := context.Background()
	_ = r
	applyFastWith(ctx, nil, list, false)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		applyFastWith(ctx, newToolReads(), list, false)
	}
}

func BenchmarkHeartbeatPartial400With10Online(b *testing.B) {
	r, list := newRealRig(b, 400)
	ctx := context.Background()
	_ = r
	applyFastWith(ctx, nil, list, false)
	online := list[:10]
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		applyFastWith(ctx, newToolReads(), online, true)
	}
}
