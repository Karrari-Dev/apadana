//go:build linux

package bootidentity

import (
	"errors"
	"io"
	"os"

	"apadana.local/apadana/internal/domain/command"
	"golang.org/x/sys/unix"
)

const bootPath = "/proc/sys/kernel/random/boot_id"

var errIdentity = errors.New("invalid kernel boot identity")

func Current() (string, error) {
	fd, err := unix.Open(bootPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errIdentity
	}
	f := os.NewFile(uintptr(fd), "kernel boot identity")
	defer f.Close()
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstatfs(fd, &fs) != nil || unix.Fstat(fd, &st) != nil || !trustedFile(int64(fs.Type), int64(fs.Flags), st.Mode, st.Uid, st.Size) {
		return "", errIdentity
	}
	body, err := io.ReadAll(io.LimitReader(f, 38))
	if err != nil || len(body) != 37 || body[36] != '\n' || !command.ValidID(string(body[:36])) {
		return "", errIdentity
	}
	return string(body[:36]), nil
}

func trustedFile(typ, flags int64, mode, owner uint32, size int64) bool {
	if mode&unix.S_IFMT != unix.S_IFREG || owner != 0 || mode&0022 != 0 {
		return false
	}
	return typ == unix.PROC_SUPER_MAGIC || typ == unix.TMPFS_MAGIC && flags&unix.ST_RDONLY != 0 && size == 37
}
