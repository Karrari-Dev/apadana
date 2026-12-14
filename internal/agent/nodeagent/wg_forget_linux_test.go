package nodeagent

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeletedPeerLeavesNoWireGuardHold(t *testing.T) {
	kept := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	gone := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("g", 32)))
	dir := t.TempDir()
	prev := stateDir
	stateDir = dir
	t.Cleanup(func() {
		stateDir = prev
		wgHoldMu.Lock()
		wgHoldUntil = map[string]int64{}
		wgBlocked = map[string]bool{}
		wgHoldMu.Unlock()
	})
	wgHoldMu.Lock()
	wgHoldUntil = map[string]int64{kept: 1, gone: 1}
	wgBlocked = map[string]bool{kept: true, gone: true}
	wgHoldMu.Unlock()
	forgetGoneWireGuard([]wirePeer{{User: "alice", Public: kept, Address: "10.8.0.2"}})
	wgHoldMu.Lock()
	_, holdKept := wgHoldUntil[kept]
	_, holdGone := wgHoldUntil[gone]
	blockKept, blockGone := wgBlocked[kept], wgBlocked[gone]
	wgHoldMu.Unlock()
	if !holdKept || !blockKept {
		t.Fatal("a peer that still exists lost its hold")
	}
	if holdGone || blockGone {
		t.Fatal("a deleted peer kept its hold")
	}
	if err := os.WriteFile(filepath.Join(dir, "peers.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	enforceWireGuard(context.Background())
	wgHoldMu.Lock()
	left := len(wgHoldUntil) + len(wgBlocked)
	wgHoldMu.Unlock()
	if left != 0 {
		t.Fatalf("the enforcement pass kept %d entries for peers that no longer exist", left)
	}
}
