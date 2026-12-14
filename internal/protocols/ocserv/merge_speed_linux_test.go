//go:build linux

package ocserv

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/vpnpool"
)

func TestMergeSpeedsNeverUnshapesAnUnlistedAnyConnectSession(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ocserv.conf"), []byte("device = apocs0\nipv4-network = "+vpnpool.Network(vpnpool.PanelAnyConnect)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var calls []string
	oldTC, oldLink := tcCombined, linkCombined
	t.Cleanup(func() { tcCombined, linkCombined = oldTC, oldLink })
	tcCombined = func(args ...string) ([]byte, error) {
		mu.Lock()
		calls = append(calls, strings.Join(args, " "))
		mu.Unlock()
		return nil, nil
	}
	linkCombined = func(args ...string) ([]byte, error) { return []byte(strings.Join(args, " ")), nil }
	bobToken, ok := classToken("10.72.0.3")
	if !ok {
		t.Fatal("test address is outside the pool")
	}
	unshapedBob := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, call := range calls {
			if strings.Contains(call, " del ") || strings.HasPrefix(call, "class del") || strings.HasPrefix(call, "filter del") {
				if strings.HasSuffix(call, "1:"+bobToken) || strings.Contains(call, "1:"+bobToken+" ") || strings.Contains(call, "pref "+strconv.FormatUint(hexToken(bobToken), 10)+" ") || strings.Contains(call, "10.72.0.3") {
					return true
				}
			}
		}
		return false
	}
	rate := func(v int64) *int64 { return &v }
	r := &Running{dir: dir}
	pass := func(apply func([]SpeedLimit) error, limits []SpeedLimit) {
		r.usersMu.Lock()
		r.usersAt = time.Now()
		r.users = map[string][]map[string]any{
			"alice": {{"Username": "alice", "IPv4": "10.72.0.2", "Device": "apocs0"}},
			"bob":   {{"Username": "bob", "IPv4": "10.72.0.3", "Device": "apocs0"}},
		}
		r.usersMu.Unlock()
		mu.Lock()
		calls = nil
		mu.Unlock()
		if err := apply(limits); err != nil {
			t.Fatal(err)
		}
	}
	pass(r.ApplySpeeds, []SpeedLimit{{Name: "alice", Kbps: rate(1000)}, {Name: "bob", Kbps: rate(2000)}})
	pass(r.MergeSpeeds, []SpeedLimit{{Name: "alice", Kbps: rate(500)}})
	if unshapedBob() {
		t.Fatal("a partial pass removed the shape of a user it did not list")
	}
	r.shapedMu.Lock()
	kept, aliceNow := r.shaped["10.72.0.3"], r.shaped["10.72.0.2"]
	r.shapedMu.Unlock()
	if kept.kbps != 2000 || aliceNow.kbps != 500 {
		t.Fatalf("partial pass: bob=%+v alice=%+v", kept, aliceNow)
	}
	pass(r.ApplySpeeds, []SpeedLimit{{Name: "alice", Kbps: rate(500)}})
	if !unshapedBob() {
		t.Fatal("a full pass kept the shape of a user it no longer lists")
	}
}
