//go:build linux

package secretbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func privateFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("private fixture chmod")
	}
	path := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(path, []byte(testKeyringJSON()), 0600); err != nil {
		t.Fatal("private fixture write")
	}

	if b, err := Load(path); err != nil || b == nil {
		t.Fatal("fixture has unsafe ancestors; configure a private TMPDIR with trusted parents")
	}
	return dir, path
}

func requireKeyringDenied(t *testing.T, path string) {
	t.Helper()
	if b, err := Load(path); err != ErrKeyring || b != nil {
		t.Fatal("unsafe keyring accepted or raw error escaped")
	}
}

func TestLoadLinuxPrivateFile(t *testing.T) {
	_, path := privateFixture(t)
	b, err := Load(path)
	if err != nil {
		t.Fatal("load")
	}
	e, err := b.Seal(testBinding(), testMaterial(7))
	if err != nil {
		t.Fatal("seal")
	}
	if got, err := b.Open(testBinding(), e); err != nil || got != testMaterial(7) {
		t.Fatal("loaded key did not roundtrip")
	}
}

func TestLoadLinuxPathAndTypeGuards(t *testing.T) {
	for _, name := range []string{"relative", "unclean", "nul", "missing", "leaf_symlink", "parent_symlink", "directory", "fifo", "hardlink", "empty", "oversize", "invalid_json"} {
		t.Run(name, func(t *testing.T) {
			dir, path := privateFixture(t)
			switch name {
			case "relative":
				path = "keyring.json"
			case "unclean":
				path = dir + "/./keyring.json"
			case "nul":
				path += "\x00x"
			case "missing":
				path = filepath.Join(dir, "absent.json")
			case "leaf_symlink":
				link := filepath.Join(dir, "link")
				if err := os.Symlink(path, link); err != nil {
					t.Fatal("symlink fixture")
				}
				path = link
			case "parent_symlink":
				link := filepath.Join(dir, "parent-link")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal("parent symlink fixture")
				}
				path = filepath.Join(link, "keyring.json")
			case "directory":
				path = dir
			case "fifo":
				path = filepath.Join(dir, "fifo")
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal("fifo fixture")
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(dir, "hardlink")); err != nil {
					t.Fatal("hardlink fixture")
				}
			case "empty":
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal("empty fixture")
				}
			case "oversize":
				if err := os.WriteFile(path, []byte(strings.Repeat(" ", 4097)), 0600); err != nil {
					t.Fatal("large fixture")
				}
			case "invalid_json":
				if err := os.WriteFile(path, []byte("not-json"), 0600); err != nil {
					t.Fatal("invalid fixture")
				}
			}
			requireKeyringDenied(t, path)
		})
	}
}

func TestLoadLinuxPermissionGuards(t *testing.T) {
	for _, mode := range []os.FileMode{0400, 0640, 0601, 0666, 0700, 0600 | os.ModeSetuid} {
		t.Run(mode.String(), func(t *testing.T) {
			_, path := privateFixture(t)
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal("file mode fixture")
			}
			s, err := os.Stat(path)
			if err != nil || s.Mode().Perm() != mode.Perm() || s.Mode()&os.ModeSetuid != mode&os.ModeSetuid {
				t.Fatal("fixture mode not applied")
			}
			requireKeyringDenied(t, path)
		})
	}
	for _, mode := range []os.FileMode{0720, 0702, 0777, 0777 | os.ModeSticky} {
		t.Run("parent_"+mode.String(), func(t *testing.T) {
			dir, path := privateFixture(t)
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal("parent mode fixture")
			}
			defer os.Chmod(dir, 0700)
			s, err := os.Stat(dir)
			if err != nil || s.Mode().Perm() != mode.Perm() {
				t.Fatal("unsafe parent fixture not applied")
			}
			requireKeyringDenied(t, path)
		})
	}
	for _, target := range []string{"file", "parent"} {
		t.Run("owner_"+target, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("changing synthetic fixture owner requires root")
			}
			dir, path := privateFixture(t)
			p := path
			if target == "parent" {
				p = dir
			}
			if err := os.Chown(p, 65534, 65534); err != nil {
				t.Fatal("owner fixture")
			}
			defer os.Chown(p, 0, 0)
			requireKeyringDenied(t, path)
		})
	}
}
