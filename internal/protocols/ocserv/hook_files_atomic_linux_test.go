package ocserv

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
	r := &Running{dir: dir}
	one, two := int64(1), int64(2)
	if err := r.writeConnectionCap("alice", &one); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "caps", "alice")
	before := fileInode(t, path)
	if err := r.writeConnectionCap("alice", &two); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(path); string(body) != "2\n" || fileInode(t, path) == before {
		t.Fatalf("the cap file was rewritten in place: %q", body)
	}
	if err := holdClient(dir, "alice"); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(dir, "held")
	before = fileInode(t, held)
	if err := holdClient(dir, "bob"); err != nil {
		t.Fatal(err)
	}
	after := fileInode(t, held)
	if after == before {
		t.Fatal("the held file the connect hook greps was appended in place")
	}
	if err := releaseClient(dir, "alice"); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(held); string(body) != "bob\n" || fileInode(t, held) == after {
		t.Fatalf("release rewrote held in place: %q", body)
	}
}
