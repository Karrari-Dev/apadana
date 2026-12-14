//go:build linux

package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func ownedFileFixture(t *testing.T) (string, upgradeFile, []byte) {
	t.Helper()
	dir := installFileFixture(t)
	path := filepath.Join(dir, "owned-file")
	old, newData := []byte("synthetic old owned material"), []byte("synthetic replacement material")
	if os.WriteFile(path, old, 0600) != nil {
		t.Fatal("private owned-file fixture")
	}
	before := ownedFile{Path: path, SHA256: hexBytesHash(old), Mode: 0600, UID: 0, GID: 0}
	after := before
	after.SHA256 = hexBytesHash(newData)
	return path, upgradeFile{Before: before, After: &after}, newData
}

func TestOwnedFileRootCASAndReadOnlyCompletedReplay(t *testing.T) {
	path, target, data := ownedFileFixture(t)
	ctx := context.Background()
	if applyUpgradeFile(ctx, path, target, data) != nil {
		t.Fatal("verified old file CAS failed")
	}
	_, before, err := hashRegular(path, 0, 0, 0600, 4096)
	if err != nil {
		t.Fatal("new file snapshot")
	}
	if applyUpgradeFile(ctx, path, target, data) != nil {
		t.Fatal("known new file retry rejected")
	}
	if confirmCompletedUpgradeFile(ctx, path, target) != nil {
		t.Fatal("completed read-only durability confirmation failed")
	}
	_, after, err := hashRegular(path, 0, 0, 0600, 4096)
	if err != nil || before != after {
		t.Fatal("completed replay replaced or modified a file inode/metadata")
	}
}

func TestOwnedFileRootCompletedReplayRejectsReversion(t *testing.T) {
	for _, kind := range []string{"old-reversion", "foreign-bytes"} {
		t.Run(kind, func(t *testing.T) {
			path, target, _ := ownedFileFixture(t)
			if kind == "foreign-bytes" && os.WriteFile(path, []byte("foreign"), 0600) != nil {
				t.Fatal("foreign fixture")
			}
			_, before, _ := hashRegular(path, 0, 0, 0600, 4096)
			if confirmCompletedUpgradeFile(context.Background(), path, target) == nil {
				t.Fatal("completed witness accepted old data")
			}
			_, after, e := hashRegular(path, 0, 0, 0600, 4096)
			if e != nil || after != before {
				t.Fatal("rejected completed replay mutated an object")
			}
		})
	}
}

func TestOwnedFileRootHasNoDeletionPath(t *testing.T) {
	path, target, data := ownedFileFixture(t)
	target.After = nil
	ctx := context.Background()
	if err := applyUpgradeFile(ctx, path, target, data); !errors.Is(err, ErrInvalid) {
		t.Fatalf("delete-shaped apply: %v", err)
	}
	if err := confirmCompletedUpgradeFile(ctx, path, target); !errors.Is(err, ErrInvalid) {
		t.Fatalf("delete-shaped confirm: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal("owned file was removed by a delete-shaped target")
	}
	if err := confirmCompletedUpgradeFile(ctx, path, target); !errors.Is(err, ErrInvalid) {
		t.Fatalf("absent file accepted as a completed deletion: %v", err)
	}
}

func TestOwnedFileRootReplacementControl(t *testing.T) {
	path, target, data := ownedFileFixture(t)
	if applyUpgradeFile(context.Background(), path, target, data) != nil {
		t.Fatal("replacement refused")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(data) {
		t.Fatal("replacement not written")
	}
}

func TestOwnedInventoryRejectsAnOldHash(t *testing.T) {
	path, target, data := ownedFileFixture(t)
	if applyUpgradeFile(context.Background(), path, target, data) != nil {
		t.Fatal("new fixture")
	}
	o := ownership{Files: []ownedFile{*target.After}}
	if verifyUpgradeFiles(context.Background(), o) != nil {
		t.Fatal("exact inventory rejected")
	}
	if os.WriteFile(path, []byte("synthetic old owned material"), 0600) != nil {
		t.Fatal("rollback fixture")
	}
	if verifyUpgradeFiles(context.Background(), o) == nil {
		t.Fatal("inventory accepted an old hash")
	}
	if os.Remove(path) != nil || verifyUpgradeFiles(context.Background(), o) == nil {
		t.Fatal("inventory accepted a missing owned file")
	}
}
