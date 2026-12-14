//go:build linux

package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplySSLHandsTheTreeToTheAPIOwner(t *testing.T) {
	stage := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stage, "panel-0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "panel-0", "privkey.pem"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "panel-0", "fullchain.pem"), []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	prevRoot, prevOwner, prevChown := sslLiveRoot, sslTreeOwner, chownPath
	t.Cleanup(func() {
		sslLiveRoot, sslTreeOwner, chownPath = prevRoot, prevOwner, prevChown
	})
	sslLiveRoot = filepath.Join(root, "ssl")
	sslTreeOwner = func() (int, int, bool) { return 42, 43, true }
	seen := map[string][2]int{}
	chownPath = func(path string, uid, gid int) error {
		seen[path] = [2]int{uid, gid}
		return nil
	}
	if err := ApplySSL(stage); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		sslLiveRoot,
		filepath.Join(sslLiveRoot, "panel-0"),
		filepath.Join(sslLiveRoot, "panel-0", "privkey.pem"),
		filepath.Join(sslLiveRoot, "panel-0", "fullchain.pem"),
	} {
		got, ok := seen[name]
		if !ok || got != [2]int{42, 43} {
			t.Fatal(name, ok, got)
		}
	}
	key, err := os.Stat(filepath.Join(sslLiveRoot, "panel-0", "privkey.pem"))
	if err != nil || key.Mode().Perm() != 0o640 {
		t.Fatal(key, err)
	}
	dir, err := os.Stat(filepath.Join(sslLiveRoot, "panel-0"))
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Fatal(dir, err)
	}
}
