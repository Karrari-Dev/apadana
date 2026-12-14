//go:build linux

package journal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxRejectsBroadPermissions(t *testing.T) {
	for _, kind := range []string{"directory", "parent", "database", "lock", "wal", "shm"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "private")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if kind == "directory" {
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			} else if kind == "parent" {
				if err := os.Chmod(parent, 0777); err != nil {
					t.Fatal(err)
				}
			} else {
				name := databaseName
				switch kind {
				case "lock":
					name = lockName
				case "wal":
					name += "-wal"
				case "shm":
					name += "-shm"
				}
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}

				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != 0644 {
					t.Fatalf("unsafe fixture mode = %04o, want 0644", got)
				}
			}
			if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnsafePath) {
				if got != nil {
					got.Close()
				}
				t.Fatal(err)
			}
		})
	}
}
