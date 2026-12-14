//go:build linux

package localnode

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func rootConfigDirectory(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root-private loader fixture requires EUID0")
	}
	dir := t.TempDir()
	for p := dir; ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if unix.Lstat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			t.Skip("NOT_RUN: secure root-owned non-writable TMPDIR ancestors required")
		}
		if p == "/" {
			break
		}
	}
	return dir
}
func writeRootConfig(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "local-node.json")
	if os.WriteFile(p, configFixture(t), 0600) != nil {
		t.Fatal("synthetic config write")
	}
	return p
}

func TestConfigLinuxRootPrivateLoader(t *testing.T) {
	for _, name := range []string{"valid", "leaf-symlink", "parent-symlink", "hardlink", "world-readable", "writable-parent", "fifo", "empty", "oversize", "foreign-owner"} {
		t.Run(name, func(t *testing.T) {
			dir := rootConfigDirectory(t)
			p := writeRootConfig(t, dir)
			load := p
			switch name {
			case "leaf-symlink":
				load = filepath.Join(dir, "alias")
				if os.Symlink(p, load) != nil {
					t.Fatal("symlink fixture")
				}
			case "parent-symlink":
				sub := filepath.Join(dir, "sub")
				if os.Mkdir(sub, 0700) != nil {
					t.Fatal("parent fixture")
				}
				target := writeRootConfig(t, sub)
				alias := filepath.Join(dir, "alias")
				if os.Symlink(sub, alias) != nil {
					t.Fatal("parent symlink")
				}
				load = filepath.Join(alias, filepath.Base(target))
			case "hardlink":
				if os.Link(p, filepath.Join(dir, "hardlink")) != nil {
					t.Fatal("hardlink fixture")
				}
			case "world-readable":
				if os.Chmod(p, 0644) != nil {
					t.Fatal("mode fixture")
				}
			case "writable-parent":
				if os.Chmod(dir, 0720) != nil {
					t.Fatal("parent mode fixture")
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
			case "fifo":
				load = filepath.Join(dir, "fifo")
				if unix.Mkfifo(load, 0600) != nil {
					t.Fatal("FIFO fixture")
				}
			case "empty":
				if os.WriteFile(p, nil, 0600) != nil {
					t.Fatal("empty fixture")
				}
			case "oversize":
				if os.WriteFile(p, make([]byte, maxConfigBytes+1), 0600) != nil {
					t.Fatal("size fixture")
				}
			case "foreign-owner":
				if os.Chown(p, 65534, 65534) != nil {
					t.Skip("NOT_RUN: chown capability required for foreign-owner fixture")
				}
			}
			cfg, err := Load(load)
			if name == "valid" {
				if err != nil || cfg.SchemaVersion != 2 {
					t.Fatal("real root-private config rejected")
				}
				return
			}
			if err != ErrConfig || cfg.NodeID != "" {
				t.Fatal("unsafe real config admitted or partial result returned")
			}
		})
	}
}

func TestConfigLinuxStatGuards(t *testing.T) {
	base := unix.Stat_t{Mode: unix.S_IFREG | 0600, Uid: 0, Nlink: 1, Size: 1}
	if !configSafeFile(base) || !configSameFile(base, base) {
		t.Fatal("valid stable file metadata")
	}
	for _, name := range []string{"uid", "mode", "type", "links", "size-zero", "size-over", "device", "inode", "gid", "mtime", "ctime"} {
		t.Run(name, func(t *testing.T) {
			v := base
			switch name {
			case "uid":
				v.Uid = 1
			case "mode":
				v.Mode = unix.S_IFREG | 0644
			case "type":
				v.Mode = unix.S_IFIFO | 0600
			case "links":
				v.Nlink = 2
			case "size-zero":
				v.Size = 0
			case "size-over":
				v.Size = maxConfigBytes + 1
			case "device":
				v.Dev++
			case "inode":
				v.Ino++
			case "gid":
				v.Gid++
			case "mtime":
				v.Mtim.Nsec++
			case "ctime":
				v.Ctim.Nsec++
			}
			if configSameFile(base, v) {
				t.Fatal("changed config metadata considered stable")
			}
			if name == "uid" || name == "mode" || name == "type" || name == "links" || name == "size-zero" || name == "size-over" {
				if configSafeFile(v) {
					t.Fatal("unsafe config file metadata")
				}
			}
		})
	}
}

func TestConfigLinuxUnprivilegedRoleFailsBeforeFilesystem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("NOT_RUN: this case requires an actual non-root process")
	}
	if cfg, err := Load("/not-read/private-config.json"); err != ErrDenied || cfg.NodeID != "" {
		t.Fatal("non-root loader attempted admission")
	}
	cfg, err := parseConfig(configFixture(t))
	if err != nil {
		t.Fatal("public config fixture")
	}
	if err := Run(context.Background(), cfg); err != ErrDenied {
		t.Fatal("non-root role admitted")
	}
}

func TestConfigLinuxMissingInterfaceDoesNotCreateState(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root preflight fixture required")
	}
	cfg, err := parseConfig(configFixture(t))
	if err != nil {
		t.Fatal("public config fixture")
	}
	parent := os.Getenv("APADANA_UID_FIXTURE_EXEC_DIR")
	if parent == "" {
		t.Skip("NOT_RUN: controller-provided short root fixture directory required")
	}
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || filepath.Dir(parent) != "/run" || !strings.HasPrefix(filepath.Base(parent), "apadana-go-lab-uid-") || len(filepath.Base(parent)) > 100 {
		t.Fatal("unsafe short root fixture directory")
	}
	suffix := strings.TrimPrefix(filepath.Base(parent), "apadana-go-lab-uid-")
	if suffix == "" {
		t.Fatal("missing short root fixture identity")
	}
	for _, c := range suffix {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			t.Fatal("unsafe short root fixture identity")
		}
	}
	for p := parent; ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if unix.Lstat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 || p == parent && st.Mode&07777 != 0755 {
			t.Fatal("short root fixture ancestor is unsafe")
		}
		if p == "/" {
			break
		}
	}
	dir, err := os.MkdirTemp(parent, "pc-")
	if err != nil {
		t.Fatal("private short preflight directory")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfg.JournalDirectory = filepath.Join(dir, "journal")
	cfg.SocketPath = filepath.Join(dir, "local.sock")
	cfg.Interfaces[0].Name = "apdtmiss0000001"
	if len(cfg.SocketPath) > 100 {
		t.Fatal("controller fixture socket path still exceeds native bound")
	}

	dev, err := os.Open("/proc/net/dev")
	if err != nil {
		t.Fatal("private interface inventory unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(dev, 65537))
	_ = dev.Close()
	if err != nil || len(raw) > 65536 {
		t.Fatal("private interface inventory invalid")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == cfg.Interfaces[0].Name {
			t.Fatal("missing-interface fixture unexpectedly exists")
		}
	}
	if err := Run(context.Background(), cfg); err != ErrInterface {
		t.Fatal("missing interface did not fail explicit prerequisite")
	}
	if _, err := os.Lstat(cfg.JournalDirectory); !os.IsNotExist(err) {
		t.Fatal("missing interface created a journal")
	}
	if _, err := os.Lstat(cfg.SocketPath); !os.IsNotExist(err) {
		t.Fatal("missing interface created a socket")
	}
}

func TestConfigLinuxPathAndNoFollowInputs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: root loader path gate required")
	}
	for _, p := range []string{"", "relative", "/", "/run/../run/config", "/run/config\x00x"} {
		if _, err := Load(p); err != ErrConfig {
			t.Fatal("invalid root config path admitted")
		}
	}
}
