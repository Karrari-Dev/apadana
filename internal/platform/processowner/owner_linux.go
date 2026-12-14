//go:build linux

package processowner

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const ownerLockName = ".panel-api.lock"

func Acquire(directory string) (*Owner, error) {
	dir, err := openDirectory(directory)
	if err != nil {
		return nil, ErrOwner
	}
	defer unix.Close(dir)

	fd, err := unix.Openat(dir, ownerLockName, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrOwner
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = unix.Close(fd)
		}
	}()
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || !validLock(before) {
		return nil, ErrOwner
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrOwner
	}

	var held, entry unix.Stat_t
	if unix.Fstat(fd, &held) != nil || unix.Fstatat(dir, ownerLockName, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil || !validLock(held) || !validLock(entry) || held.Dev != entry.Dev || held.Ino != entry.Ino || held.Dev != before.Dev || held.Ino != before.Ino {
		return nil, ErrOwner
	}
	o := &Owner{state: &ownerState{close: func() error { return unix.Close(fd) }}}
	transferred = true
	return o, nil
}

func validLock(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

func openDirectory(directory string) (int, error) {
	if len(directory) == 0 || len(directory) > 4096 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" || strings.IndexByte(directory, 0) >= 0 {
		return -1, ErrOwner
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, ErrOwner
	}
	for _, part := range strings.Split(strings.TrimPrefix(directory, "/"), "/") {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, ErrOwner
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return -1, ErrOwner
	}
	return fd, nil
}
