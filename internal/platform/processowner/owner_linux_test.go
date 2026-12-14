//go:build linux

package processowner

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func ownerDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("private owner fixture unavailable")
	}
	return dir
}
func rejectOwner(t *testing.T, path string) {
	t.Helper()
	owner, err := Acquire(path)
	if owner != nil {
		_ = owner.Close()
		t.Fatal("unsafe owner fixture was acquired")
	}
	if !errors.Is(err, ErrOwner) {
		t.Fatal("owner rejection exposed a different error")
	}
}

func TestOwnerDoubleOpenCloseCopiesAndRetake(t *testing.T) {
	dir := ownerDirectory(t)
	first, err := Acquire(dir)
	if err != nil {
		t.Fatal("owner acquisition failed")
	}
	t.Cleanup(func() { _ = first.Close() })
	copyOwner := *first
	rejectOwner(t, dir)
	if err := copyOwner.Close(); err != nil {
		t.Fatal("value-copy close failed")
	}
	if err := first.Close(); err != nil {
		t.Fatal("repeat pointer close failed")
	}
	next, err := Acquire(dir)
	if err != nil {
		t.Fatal("owner not released after close")
	}
	t.Cleanup(func() { _ = next.Close() })

	if err := copyOwner.Close(); err != nil {
		t.Fatal("stale repeated close failed")
	}
	rejectOwner(t, dir)
	if err := next.Close(); err != nil {
		t.Fatal("replacement close failed")
	}
	last, err := Acquire(dir)
	if err != nil {
		t.Fatal("retake after replacement close failed")
	}
	if err := last.Close(); err != nil {
		t.Fatal("last close failed")
	}
	var absent *Owner
	if err := absent.Close(); err != nil {
		t.Fatal("nil owner close not idempotent")
	}
}

func TestOwnerConcurrentCopyClose(t *testing.T) {
	dir := ownerDirectory(t)
	owner, err := Acquire(dir)
	if err != nil {
		t.Fatal("owner fixture acquisition failed")
	}
	errs := make(chan error, 32)
	var group sync.WaitGroup
	for range 32 {
		copyOwner := *owner
		group.Go(func() { errs <- copyOwner.Close() })
	}
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent close failed")
		}
	}
	retaken, err := Acquire(dir)
	if err != nil {
		t.Fatal("concurrent closes retained owner lock")
	}
	_ = retaken.Close()
}

func TestOwnerRejectsUnsafeDirectory(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0770, 0000, 0700 | os.ModeSticky} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := ownerDirectory(t)
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal("mode fixture unavailable")
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
			rejectOwner(t, dir)
		})
	}
	dir := ownerDirectory(t)
	for name, path := range map[string]string{"empty": "", "relative": "relative-owner-path", "unclean": dir + "/.", "trailing": dir + "/", "missing": filepath.Join(dir, "missing")} {
		t.Run(name, func(t *testing.T) { rejectOwner(t, path) })
	}
	file := filepath.Join(dir, "ordinary-file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal("file fixture unavailable")
	}
	rejectOwner(t, file)
	leafLink := filepath.Join(ownerDirectory(t), "leaf-link")
	if err := os.Symlink(dir, leafLink); err != nil {
		t.Fatal("leaf symlink fixture unavailable")
	}
	rejectOwner(t, leafLink)
	real := ownerDirectory(t)
	if err := os.Mkdir(filepath.Join(real, "child"), 0700); err != nil {
		t.Fatal("parent fixture unavailable")
	}
	parentLink := filepath.Join(ownerDirectory(t), "parent-link")
	if err := os.Symlink(real, parentLink); err != nil {
		t.Fatal("parent symlink fixture unavailable")
	}
	rejectOwner(t, filepath.Join(parentLink, "child"))
}

func TestOwnerRejectsUnsafeLockFile(t *testing.T) {
	for name, setup := range map[string]func(string) error{
		"world-readable": func(path string) error {
			if err := os.WriteFile(path, nil, 0600); err != nil {
				return err
			}
			return os.Chmod(path, 0644)
		},
		"group-writable": func(path string) error {
			if err := os.WriteFile(path, nil, 0600); err != nil {
				return err
			}
			return os.Chmod(path, 0660)
		},
		"no-permissions": func(path string) error { return os.WriteFile(path, nil, 0000) },
		"directory":      func(path string) error { return os.Mkdir(path, 0700) },
		"fifo":           func(path string) error { return unix.Mkfifo(path, 0600) },
		"symlink": func(path string) error {
			target := filepath.Join(filepath.Dir(path), "other")
			if err := os.WriteFile(target, nil, 0600); err != nil {
				return err
			}
			return os.Symlink(target, path)
		},
		"hardlink": func(path string) error {
			target := filepath.Join(filepath.Dir(path), "other")
			if err := os.WriteFile(target, nil, 0600); err != nil {
				return err
			}
			return os.Link(target, path)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := ownerDirectory(t)
			path := filepath.Join(dir, ".panel-api.lock")
			if err := setup(path); err != nil {
				t.Fatal("unsafe lock fixture unavailable")
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal("unsafe lock fixture missing")
			}
			started := time.Now()
			rejectOwner(t, dir)
			if time.Since(started) > time.Second {
				t.Fatal("unsafe file blocked instead of failing closed")
			}
			after, err := os.Lstat(path)
			if err != nil || after.Mode() != before.Mode() {
				t.Fatal("owner repaired or removed an unsafe input")
			}
		})
	}
}

func TestOwnerRequiresCurrentEUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: isolated root fixture required for foreign-owner metadata")
	}
	for _, target := range []string{"directory", "lockfile"} {
		t.Run(target, func(t *testing.T) {
			dir := ownerDirectory(t)
			path := dir
			if target == "lockfile" {
				path = filepath.Join(dir, ".panel-api.lock")
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal("foreign lock fixture unavailable")
				}
			}
			if err := os.Chown(path, 65534, 65534); err != nil {
				t.Fatal("foreign ownership fixture unavailable")
			}
			t.Cleanup(func() { _ = os.Chown(path, 0, 0) })
			rejectOwner(t, dir)
		})
	}
}

func TestOwnerCreatedFileMetadata(t *testing.T) {
	dir := ownerDirectory(t)
	owner, err := Acquire(dir)
	if err != nil {
		t.Fatal("owner acquisition failed")
	}
	defer owner.Close()
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(dir, ".panel-api.lock"), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		t.Fatal("created owner lock metadata unsafe")
	}
}
