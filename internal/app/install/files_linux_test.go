//go:build linux

package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func installFileFixture(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: requires actual root filesystem fixture")
	}
	parent := "/run"
	if configured := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR"); configured != "" {
		if !strings.HasPrefix(configured, "/run/apadana-go-lab-uid-") || !validPath(configured) {
			t.Fatal("invalid explicit fixture parent")
		}
		fd, e := openParent(configured + "/probe")
		if e != nil {
			t.Fatal("unsafe explicit fixture parent")
		}
		unix.Close(fd)
		parent = configured
	}
	d, e := os.MkdirTemp(parent, "apd-install-")
	if e != nil {
		t.Skip("NOT_RUN: isolated root writable fixture unavailable")
	}
	t.Cleanup(func() {
		if filepath.Dir(d) != parent || !strings.HasPrefix(filepath.Base(d), "apd-install-") {
			t.Error("invalid owned fixture cleanup")
			return
		}
		_ = os.RemoveAll(d)
	})
	if os.Chmod(d, 0700) != nil {
		t.Fatal("fixture mode")
	}
	return d
}
func TestInstallLinuxPrivateInputRejectsUnsafeObjects(t *testing.T) {
	for _, name := range []string{"valid", "public-mode", "symlink", "hardlink", "oversize", "fifo"} {
		t.Run(name, func(t *testing.T) {
			d := installFileFixture(t)
			p := filepath.Join(d, "input")
			if name == "fifo" {
				if unix.Mkfifo(p, 0600) != nil {
					t.Fatal("fixture FIFO")
				}
			} else {
				if os.WriteFile(p, []byte("synthetic private input"), 0600) != nil {
					t.Fatal("fixture write")
				}
			}
			switch name {
			case "public-mode":
				_ = os.Chmod(p, 0644)
			case "symlink":
				_ = os.Rename(p, p+"-target")
				_ = os.Symlink(p+"-target", p)
			case "hardlink":
				_ = os.Link(p, p+"-alias")
			case "oversize":
				_ = os.WriteFile(p, bytes.Repeat([]byte("x"), 128), 0600)
			}
			b, e := privateInput(p, 64)
			defer clear(b)
			if name == "valid" {
				if e != nil || string(b) != "synthetic private input" {
					t.Fatal("valid private input rejected")
				}
			} else if e == nil {
				t.Fatal("unsafe object accepted")
			}
		})
	}
}
func TestInstallLinuxAtomicFileRefusesUnknownAndPreservesDrift(t *testing.T) {
	d := installFileFixture(t)
	p := filepath.Join(d, "owned")
	before, e := atomicFile(p, []byte("first"), 0600, 0, 0, nil)
	if e != nil {
		t.Fatal("initial publish failed")
	}
	if _, e = atomicFile(p, []byte("second"), 0600, 0, 0, nil); !errors.Is(e, ErrConflict) {
		t.Fatal("unknown overwrite accepted")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "first" {
		t.Fatal("unknown file changed")
	}
	next, e := atomicFile(p, []byte("second"), 0600, 0, 0, &before)
	if e != nil {
		t.Fatal("exact owned replace failed")
	}
	if _, e = atomicFile(p, []byte("third"), 0600, 0, 0, &before); !errors.Is(e, ErrDrift) {
		t.Fatal("stale identity accepted")
	}
	if os.Chmod(p, 0644) != nil {
		t.Fatal("fixture chmod")
	}
	if _, e = atomicFile(p, []byte("third"), 0600, 0, 0, &next); !errors.Is(e, ErrDrift) {
		t.Fatal("modified mode adopted")
	}
	b, _ = os.ReadFile(p)
	if string(b) != "second" {
		t.Fatal("drifted data changed")
	}
}
func TestInstallLinuxParentSymlinkAndWritableAncestorRefused(t *testing.T) {
	for _, name := range []string{"symlink", "writable"} {
		t.Run(name, func(t *testing.T) {
			d := installFileFixture(t)
			parent := filepath.Join(d, "parent")
			if os.Mkdir(parent, 0700) != nil {
				t.Fatal("fixture parent")
			}
			p := filepath.Join(parent, "input")
			if os.WriteFile(p, []byte("synthetic"), 0600) != nil {
				t.Fatal("fixture input")
			}
			if name == "symlink" {
				if os.Rename(parent, parent+"-target") != nil || os.Symlink(parent+"-target", parent) != nil {
					t.Fatal("fixture link")
				}
			} else {
				_ = os.Chmod(parent, 0777)
			}
			if b, e := privateInput(p, 64); e == nil {
				clear(b)
				t.Fatal("unsafe parent accepted")
			}
		})
	}
}
func TestInstallLinuxIdentitySnapshotsIncludeModeOwnerAndTimes(t *testing.T) {
	var s unix.Stat_t
	s.Dev = 1
	s.Ino = 2
	s.Mode = unix.S_IFREG | 0600
	s.Uid = 0
	s.Gid = 0
	s.Nlink = 1
	s.Size = 10
	s.Ctim.Sec = 1
	s.Mtim.Sec = 1
	old := fileIdentityOf(s)
	for _, name := range []string{"mode", "uid", "gid", "inode", "size", "mtime", "ctime"} {
		t.Run(name, func(t *testing.T) {
			changed := s
			switch name {
			case "mode":
				changed.Mode |= 0044
			case "uid":
				changed.Uid = 5
			case "gid":
				changed.Gid = 5
			case "inode":
				changed.Ino++
			case "size":
				changed.Size++
			case "mtime":
				changed.Mtim.Nsec++
			case "ctime":
				changed.Ctim.Nsec++
			}
			if fileIdentityOf(changed) == old {
				t.Fatal("changed identity collapsed")
			}
			if name != "ctime" && sameDisplaced(fileIdentityOf(changed), old) {
				t.Fatal("displaced metadata drift collapsed")
			}
		})
	}
}
func TestInstallRunnerInvalidAndCanceledNeverStartsProcess(t *testing.T) {
	for _, name := range []string{"nil-context", "canceled", "unknown-tool", "nul-argument"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			chosen := tool(255)
			args := []string{}
			var want error = ErrInvalid
			switch name {
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			case "nul-argument":
				chosen = toolIP
				args = []string{"link\x00"}
			}
			out, e := runTool(ctx, chosen, args, nil, 0, 0)
			clear(out)
			if !errors.Is(e, want) {
				t.Fatal("invalid request did not fail closed")
			}
		})
	}
}
