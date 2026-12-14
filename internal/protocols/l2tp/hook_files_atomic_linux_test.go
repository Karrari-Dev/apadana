package l2tp

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func fileInode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}

func TestCapAndHeldFilesAreReplacedNotRewrittenInPlace(t *testing.T) {
	dir := t.TempDir()
	one, two := int64(1), int64(2)
	if err := publishConnectionCap(dir, "alice", &one); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "caps", "alice")
	before := fileInode(t, path)
	if err := publishConnectionCap(dir, "alice", &two); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(path); string(body) != "2\n" || fileInode(t, path) == before {
		t.Fatalf("the cap file was rewritten in place: %q", body)
	}
	if err := writeHeld(dir, []string{"alice"}); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(dir, "held")
	before = fileInode(t, held)
	if err := writeHeld(dir, []string{"alice", "bob"}); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(held); string(body) != "alice\nbob\n" || fileInode(t, held) == before {
		t.Fatalf("the held file was rewritten in place: %q", body)
	}
}
