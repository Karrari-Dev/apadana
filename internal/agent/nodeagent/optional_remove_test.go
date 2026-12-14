package nodeagent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveOptionalIgnoresAMissingFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent")
	if err := removeOptional(missing); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "present")
	if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeOptional(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
