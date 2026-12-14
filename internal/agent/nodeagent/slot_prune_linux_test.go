//go:build linux

package nodeagent

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestEndedSlotsArePrunedAndLiveOrFreshOnesStay(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "q67user")
	if os.MkdirAll(dir, 0700) != nil {
		t.Fatal("fixture")
	}
	old := time.Now().Add(-time.Minute)
	for _, name := range []string{"1322247", "41", "77"} {
		path := filepath.Join(dir, name)
		if os.WriteFile(path, []byte("x\n"), 0600) != nil || os.Chtimes(path, old, old) != nil {
			t.Fatal("fixture")
		}
	}
	if os.WriteFile(filepath.Join(dir, "88"), []byte("x\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	pruneSlots(root, func(user, id string) bool { return user == "q67user" && id == "41" })
	for name, want := range map[string]bool{"1322247": false, "41": true, "77": false, "88": true} {
		_, err := os.Stat(filepath.Join(dir, name))
		if (err == nil) != want {
			t.Fatalf("slot %s kept=%v", name, err == nil)
		}
	}
}

func TestOnlyARunningPppdKeepsAnL2TPSlot(t *testing.T) {
	if pppdAlive(strconv.Itoa(os.Getpid())) || pppdAlive("1") || pppdAlive("x") || pppdAlive("999999999") {
		t.Fatal("a process that is not pppd kept a slot")
	}
}
