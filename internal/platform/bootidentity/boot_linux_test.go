//go:build linux

package bootidentity

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestTrustedBootIdentityMount(t *testing.T) {
	const file = unix.S_IFREG | 0444
	for _, tc := range []struct {
		typ, flags int64
		mode, uid  uint32
		size       int64
		want       bool
	}{
		{unix.PROC_SUPER_MAGIC, 0, file, 0, 0, true},
		{unix.TMPFS_MAGIC, unix.ST_RDONLY, file, 0, 37, true},
		{unix.TMPFS_MAGIC, 0, file, 0, 37, false},
		{unix.TMPFS_MAGIC, unix.ST_RDONLY, file, 1, 37, false},
		{unix.TMPFS_MAGIC, unix.ST_RDONLY, file | 0022, 0, 37, false},
		{unix.TMPFS_MAGIC, unix.ST_RDONLY, file, 0, 38, false},
		{unix.TMPFS_MAGIC, unix.ST_RDONLY, unix.S_IFLNK, 0, 37, false},
	} {
		if got := trustedFile(tc.typ, tc.flags, tc.mode, tc.uid, tc.size); got != tc.want {
			t.Errorf("metadata case %+v: %v", tc, got)
		}
	}
}
