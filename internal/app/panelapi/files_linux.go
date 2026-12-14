//go:build linux

package panelapi

import (
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func platformAllowed() error {
	if os.Geteuid() == 0 {
		return ErrDenied
	}
	return nil
}

func Load(path string) (Config, error) {
	if err := platformAllowed(); err != nil {
		return Config{}, err
	}
	raw, err := privateFile(path, maxConfigBytes)
	defer clear(raw)
	if err != nil {
		return Config{}, err
	}
	return parseConfig(raw)
}

func fileDirectory(fd int) bool {
	var s unix.Stat_t
	return unix.Fstat(fd, &s) == nil && s.Mode&unix.S_IFMT == unix.S_IFDIR && (s.Uid == 0 || s.Uid == uint32(os.Geteuid())) && s.Mode&0022 == 0
}
func privateStat(s unix.Stat_t, max int) bool {
	return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&07777 == 0600 && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1 && s.Size > 0 && s.Size <= int64(max)
}
func samePrivateFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func privateFile(path string, max int) ([]byte, error) {
	if !absolute(path, 4096) || max < 1 || max > 1<<20 {
		return nil, ErrConfig
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrConfig
	}
	defer func() { _ = unix.Close(fd) }()
	if !fileDirectory(fd) {
		return nil, ErrConfig
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, ErrConfig
		}
		_ = unix.Close(fd)
		fd = next
		if !fileDirectory(fd) {
			return nil, ErrConfig
		}
	}
	leaf, err := unix.Openat(fd, parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrConfig
	}
	f := os.NewFile(uintptr(leaf), "private-panel-api-input")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(leaf, &before) != nil || !privateStat(before, max) {
		return nil, ErrConfig
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(raw) > max || unix.Fstat(leaf, &after) != nil || !privateStat(after, max) || !samePrivateFile(before, after) || int64(len(raw)) != after.Size {
		clear(raw)
		return nil, ErrConfig
	}
	return raw, nil
}
