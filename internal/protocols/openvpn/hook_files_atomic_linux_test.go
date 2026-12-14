package openvpn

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

func TestHookFilesAreReplacedNotRewrittenInPlace(t *testing.T) {
	dir := t.TempDir()
	name := "11111111-2222-4333-8444-555555555555"
	one, two := int64(1), int64(2)
	if err := writeConnectionCap(dir, name, &one); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "caps", name)
	before := fileInode(t, path)
	if err := writeConnectionCap(dir, name, &two); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(path); string(body) != "2\n" || fileInode(t, path) == before {
		t.Fatalf("the cap file was rewritten in place: %q", body)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "caps")); len(entries) != 1 {
		t.Fatalf("temporary files left in caps: %d", len(entries))
	}
	names := filepath.Join(dir, "names")
	if err := writePrivate(names, []byte(name+" alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before = fileInode(t, names)
	if err := writePrivate(names, []byte(name+" bob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fileInode(t, names) == before {
		t.Fatal("the names file the connect hook reads was rewritten in place")
	}
	if info, _ := os.Stat(names); info.Mode().Perm() != 0o600 {
		t.Fatalf("names mode %v", info.Mode())
	}
}
