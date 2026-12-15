//go:build linux

package l2tp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClearExitedLiveMarkerKeepsRunningSessionAndAccounting(t *testing.T) {
	root, proc := t.TempDir(), t.TempDir()
	for _, d := range []string{filepath.Join(proc, "self"), filepath.Join(proc, "111"), filepath.Join(root, "live", "alice"), filepath.Join(root, "calls", "alice"), filepath.Join(root, "final", "alice")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"live.lock", "live/alice/111", "live/alice/222", "calls/alice/222", "final/alice/222"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("marker\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	clearExitedLiveMarker(root, proc, "alice", "111")
	clearExitedLiveMarker(root, proc, "alice", "222")
	if _, err := os.Stat(filepath.Join(root, "live", "alice", "222")); !os.IsNotExist(err) {
		t.Fatalf("dead L2TP session retained its live marker: %v", err)
	}
	for _, name := range []string{"live/alice/111", "calls/alice/222", "final/alice/222"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatalf("removed %s: %v", name, err)
		}
	}
}
