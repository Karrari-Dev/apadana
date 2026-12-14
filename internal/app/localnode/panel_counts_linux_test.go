//go:build linux

package localnode

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadPanelCountsReadsOnlyPlainFilesOfThePanelUser(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("alice", "2\n")
	write("bob", "1")
	write("carol", "zero")
	write("dave", "0")
	write(".tmp-erin", "3")
	secret := filepath.Join(base, "secret")
	if err := os.WriteFile(secret, []byte("7"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "frank")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "gina"), 0o600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if uid == 0 {
		t.Skip("needs a non-root owner")
	}
	got := readPanelCounts(uid, base, "elsewhere")
	if len(got) != 2 || got["alice"] != 2 || got["bob"] != 1 {
		t.Fatal(got)
	}
	if other := readPanelCounts(uid+1, base, "elsewhere"); len(other) != 0 {
		t.Fatal("files of another owner were read", other)
	}
	linked := filepath.Join(base, "linked")
	if err := os.Symlink(dir, linked); err != nil {
		t.Fatal(err)
	}
	if got := readPanelCounts(uid, base, "linked"); len(got) != 0 {
		t.Fatal("a linked directory was followed", got)
	}
	if got := readPanelCounts(uid, linked, "x"); len(got) != 0 {
		t.Fatal("a linked base was followed", got)
	}
}
