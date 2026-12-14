package wgservice

import (
	"testing"
	"time"
)

func TestResyncRateMemoryDropsExpiredEntries(t *testing.T) {
	resyncSeen.Lock()
	resyncSeen.at = nil
	resyncSeen.Unlock()
	t.Cleanup(func() {
		resyncSeen.Lock()
		resyncSeen.at = nil
		resyncSeen.Unlock()
	})
	start := time.Unix(1_800_000_000, 0)
	for user := int64(1); user <= 500; user++ {
		if !allowResync(user, 1, start) {
			t.Fatal("first resync refused", user)
		}
	}
	if allowResync(7, 1, start.Add(10*time.Second)) {
		t.Fatal("a second resync inside the window was allowed")
	}
	if !allowResync(9000, 1, start.Add(31*time.Second)) {
		t.Fatal("a new user was refused")
	}
	resyncSeen.Lock()
	left := len(resyncSeen.at)
	resyncSeen.Unlock()
	if left != 1 {
		t.Fatal("expired resync windows were kept", left)
	}
	if !allowResync(7, 1, start.Add(31*time.Second)) {
		t.Fatal("a resync after the window was refused")
	}
}
