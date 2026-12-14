package nodeagent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestNodeHookFilesAreReplacedNotRewrittenInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alice")
	if err := writeChanged(path, []byte("1\n0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inode := func() uint64 {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t).Ino
	}
	before := inode()
	if err := writeChanged(path, []byte("2\n1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(path); string(body) != "2\n1\n" || inode() == before {
		t.Fatalf("the account cap file was rewritten in place: %q", body)
	}
}
