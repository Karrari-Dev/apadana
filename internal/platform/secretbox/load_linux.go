//go:build linux

package secretbox

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func Load(path string) (*Box, error) {
	box, key, err := LoadActive(path)
	clear(key[:])
	return box, err
}

func LoadActive(path string) (*Box, [32]byte, error) {
	raw, err := readKeyring(path)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer clear(raw)
	return parseKeyringKey(raw)
}

func readKeyring(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 || path == "/" {
		return nil, ErrKeyring
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrKeyring
	}
	defer func() { _ = unix.Close(fd) }()
	if !safeDirectory(fd) {
		return nil, ErrKeyring
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, ErrKeyring
		}
		_ = unix.Close(fd)
		fd = next
		if !safeDirectory(fd) {
			return nil, ErrKeyring
		}
	}
	leaf, err := unix.Openat(fd, parts[len(parts)-1], unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrKeyring
	}
	f := os.NewFile(uintptr(leaf), "private-keyring")
	defer f.Close()
	var before unix.Stat_t
	if unix.Fstat(leaf, &before) != nil || !safeFile(before) {
		return nil, ErrKeyring
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyringBytes+1))
	var after unix.Stat_t
	if err != nil || len(raw) > maxKeyringBytes || unix.Fstat(leaf, &after) != nil ||
		!safeFile(after) || !sameFile(before, after) || int64(len(raw)) != after.Size {
		clear(raw)
		return nil, ErrKeyring
	}
	return raw, nil
}

func safeDirectory(fd int) bool {
	var s unix.Stat_t
	return unix.Fstat(fd, &s) == nil && s.Mode&unix.S_IFMT == unix.S_IFDIR &&
		(s.Uid == 0 || s.Uid == uint32(os.Geteuid())) && s.Mode&0022 == 0
}

func safeFile(s unix.Stat_t) bool {
	return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&07777 == 0600 &&
		s.Uid == uint32(os.Geteuid()) && s.Nlink == 1 && s.Size > 0 && s.Size <= maxKeyringBytes
}

func sameFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
