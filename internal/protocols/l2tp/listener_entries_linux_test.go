//go:build linux

package l2tp

import (
	"os"
	"path/filepath"
	"testing"
)

func entriesOf(t *testing.T, names ...string) []os.DirEntry {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestListenerEntriesIgnoresSharedFiles(t *testing.T) {
	shared := entriesOf(t, "wg-restore", "backup-out", "panel-live", ".panel-live-1", "ipsec.psk", "ipsec.conf", "ipsec.secrets", "xl2tpd.log")
	if listenerEntries(shared) {
		t.Fatal("shared files blocked a fresh listener")
	}
	for _, name := range []string{"options.xl2tpd", "session-up", "calls", "usage", "xl2tpd.pid"} {
		if !listenerEntries(entriesOf(t, "wg-restore", name)) {
			t.Fatalf("%s did not block", name)
		}
	}
}
