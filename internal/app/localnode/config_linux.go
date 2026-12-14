//go:build linux

package localnode

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"golang.org/x/sys/unix"
)

func platformAllowed() error {
	if os.Geteuid() != 0 {
		return ErrDenied
	}
	return nil
}

func Load(path string) (Config, error) {
	if err := platformAllowed(); err != nil {
		return Config{}, err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || path == "/" || strings.IndexByte(path, 0) >= 0 {
		return Config{}, ErrConfig
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return Config{}, ErrConfig
	}
	defer func() { _ = unix.Close(fd) }()
	if !configSafeDirectory(fd) {
		return Config{}, ErrConfig
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return Config{}, ErrConfig
		}
		_ = unix.Close(fd)
		fd = next
		if !configSafeDirectory(fd) {
			return Config{}, ErrConfig
		}
	}
	leaf, err := unix.Openat(fd, parts[len(parts)-1], unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return Config{}, ErrConfig
	}
	f := os.NewFile(uintptr(leaf), "root-local-node-config")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(leaf, &before) != nil || !configSafeFile(before) {
		return Config{}, ErrConfig
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > maxConfigBytes || unix.Fstat(leaf, &after) != nil || !configSafeFile(after) || !configSameFile(before, after) || int64(len(raw)) != after.Size {
		return Config{}, ErrConfig
	}
	return parseConfig(raw)
}
func configSafeDirectory(fd int) bool {
	var s unix.Stat_t
	return unix.Fstat(fd, &s) == nil && s.Mode&unix.S_IFMT == unix.S_IFDIR && s.Uid == 0 && s.Mode&0022 == 0
}
func configSafeFile(s unix.Stat_t) bool {
	return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&07777 == 0600 && s.Uid == 0 && s.Nlink == 1 && s.Size > 0 && s.Size <= maxConfigBytes
}
func configSameFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func resolveInterfaces(ctx context.Context, in []wireguardexec.OwnedInterface) ([]wireguardexec.OwnedInterface, error) {
	out := append([]wireguardexec.OwnedInterface(nil), in...)
	for i, v := range out {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		iface, err := net.InterfaceByName(v.Native.Name)
		if err != nil || iface.Index <= 0 {
			return nil, ErrInterface
		}
		out[i].Native.Index = iface.Index
	}
	return out, nil
}
