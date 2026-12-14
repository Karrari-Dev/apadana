package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFinishRestoreDropsTheOpenMarker(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "api", "state")
	if err := os.MkdirAll(workDir(runtime), 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(workDir(runtime), "restore-open")
	if err := os.WriteFile(marker, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if finishRestore(runtime, "abc") != "ok" {
		t.Fatal("commit")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("marker remained", err)
	}
	snap := filepath.Join(workDir(runtime), "abc.snapshot.sql.gz")
	if err := os.WriteFile(snap, []byte("not-sql"), 0o600); err != nil {
		t.Fatal(err)
	}
	recoverRestore(context.Background(), runtime, 1)
	if _, err := os.Stat(snap); err != nil {
		t.Fatal("committed restore was rolled back", err)
	}
}
