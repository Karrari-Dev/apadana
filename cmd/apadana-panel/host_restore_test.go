package main

import (
	"os"
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/panel/backup"
)

func TestRestoreStatusReadsTheToken(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "api", "state")
	if err := os.MkdirAll(backup.OutputDir(runtime), 0o700); err != nil {
		t.Fatal(err)
	}
	if restoreStatus(runtime, "job") != "" {
		t.Fatal("missing token")
	}
	if err := os.WriteFile(filepath.Join(backup.OutputDir(runtime), "job.status"), []byte("ssl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if restoreStatus(runtime, "job") != "ssl" {
		t.Fatal(restoreStatus(runtime, "job"))
	}
}
