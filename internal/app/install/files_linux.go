//go:build linux

package install

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type fileIdentity struct {
	dev, ino                                   uint64
	mode, uid, gid                             uint32
	nlink                                      uint64
	size, ctimeSec, ctimeNS, mtimeSec, mtimeNS int64
}

func fileIdentityOf(s unix.Stat_t) fileIdentity {
	return fileIdentity{uint64(s.Dev), s.Ino, s.Mode, s.Uid, s.Gid, uint64(s.Nlink), s.Size, s.Ctim.Sec, s.Ctim.Nsec, s.Mtim.Sec, s.Mtim.Nsec}
}
func rootDir(fd int) bool {
	var s unix.Stat_t
	return unix.Fstat(fd, &s) == nil && s.Mode&unix.S_IFMT == unix.S_IFDIR && s.Uid == 0 && s.Mode&022 == 0
}
func openParent(p string) (int, error) {
	if !validPath(p) {
		return -1, ErrInvalid
	}
	fd, e := unix.Open("/", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return -1, ErrDenied
	}
	if !rootDir(fd) {
		unix.Close(fd)
		return -1, ErrDenied
	}
	parent := filepath.Dir(p)
	if parent != "/" {
		for _, part := range strings.Split(strings.TrimPrefix(parent, "/"), "/") {
			next, e := unix.Openat(fd, part, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			unix.Close(fd)
			if e != nil {
				return -1, ErrDenied
			}
			fd = next
			if !rootDir(fd) {
				unix.Close(fd)
				return -1, ErrDenied
			}
		}
	}
	return fd, nil
}
func sameParent(p string, fd int) bool {
	fresh, e := openParent(p)
	if e != nil {
		return false
	}
	defer unix.Close(fresh)
	var a, b unix.Stat_t
	return rootDir(fd) && unix.Fstat(fd, &a) == nil && unix.Fstat(fresh, &b) == nil && a.Dev == b.Dev && a.Ino == b.Ino
}
func privateInput(p string, max int) ([]byte, error) {
	if os.Geteuid() != 0 {
		return nil, ErrDenied
	}
	parent, e := openParent(p)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, filepath.Base(p), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrDenied
	}
	f := os.NewFile(uintptr(fd), "install-input")
	defer f.Close()
	var before, after, pathNow unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&07777 != 0600 || before.Nlink != 1 || before.Size < 1 || before.Size > int64(max) {
		return nil, ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max || int64(len(b)) != before.Size || unix.Fstat(fd, &after) != nil || fileIdentityOf(before) != fileIdentityOf(after) || unix.Fstatat(parent, filepath.Base(p), &pathNow, unix.AT_SYMLINK_NOFOLLOW) != nil || fileIdentityOf(before) != fileIdentityOf(pathNow) || !sameParent(p, parent) {
		clear(b)
		return nil, ErrDenied
	}
	return b, nil
}
func LoadRequest(p string) (Request, error) {
	b, e := privateInput(p, maxInputBytes)
	defer clear(b)
	if e != nil {
		return Request{}, e
	}
	return parseRequest(b)
}

func atomicFile(p string, b []byte, mode uint32, uid, gid uint32, old *fileIdentity) (fileIdentity, error) {
	if os.Geteuid() != 0 || len(b) == 0 || len(b) > 64<<20 || mode&^0777 != 0 || mode&0022 != 0 || uid == ^uint32(0) || gid == ^uint32(0) {
		return fileIdentity{}, ErrInvalid
	}
	parent, e := openParent(p)
	if e != nil {
		return fileIdentity{}, e
	}
	defer unix.Close(parent)
	var nonce [16]byte
	if _, e = io.ReadFull(rand.Reader, nonce[:]); e != nil {
		return fileIdentity{}, ErrStorage
	}
	base := filepath.Base(p)
	tmp := ".apd-" + hexBytes(nonce[:])
	fd, e := unix.Openat(parent, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return fileIdentity{}, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "install-private")
	cleanup := true
	defer f.Close()
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(parent, tmp, 0)
		}
	}()
	if _, e = f.Write(b); e != nil || unix.Fchown(fd, int(uid), int(gid)) != nil || unix.Fchmod(fd, mode) != nil || f.Sync() != nil {
		return fileIdentity{}, ErrStorage
	}
	if !sameParent(p, parent) {
		return fileIdentity{}, ErrDrift
	}
	var current unix.Stat_t
	e = unix.Fstatat(parent, base, &current, unix.AT_SYMLINK_NOFOLLOW)
	if old == nil {
		if e == nil {
			return fileIdentity{}, ErrConflict
		}
		if !errors.Is(e, unix.ENOENT) {
			return fileIdentity{}, ErrStorage
		}
		if unix.Renameat2(parent, tmp, parent, base, unix.RENAME_NOREPLACE) != nil {
			return fileIdentity{}, ErrConflict
		}
	} else {
		if e != nil || fileIdentityOf(current) != *old {
			return fileIdentity{}, ErrDrift
		}

		if unix.Renameat2(parent, tmp, parent, base, unix.RENAME_EXCHANGE) != nil {
			return fileIdentity{}, ErrStorage
		}
		var displaced unix.Stat_t
		if unix.Fstatat(parent, tmp, &displaced, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameDisplaced(fileIdentityOf(displaced), *old) {
			cleanup = false
			if unix.Renameat2(parent, tmp, parent, base, unix.RENAME_EXCHANGE) == nil {
				cleanup = true
			}
			return fileIdentity{}, ErrDrift
		}
	}
	if unix.Fsync(parent) != nil {
		return fileIdentity{}, ErrPartial
	}
	var out unix.Stat_t
	if unix.Fstatat(parent, base, &out, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return fileIdentity{}, ErrPartial
	}
	return fileIdentityOf(out), nil
}
func sameDisplaced(a, b fileIdentity) bool {
	a.ctimeSec = 0
	a.ctimeNS = 0
	b.ctimeSec = 0
	b.ctimeNS = 0
	return a == b
}
func hashRegular(p string, uid, gid, mode uint32, max int) ([32]byte, fileIdentity, error) {
	var zero [32]byte
	parent, e := openParent(p)
	if e != nil {
		return zero, fileIdentity{}, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, filepath.Base(p), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return zero, fileIdentity{}, ErrDenied
	}
	f := os.NewFile(uintptr(fd), "install-owned")
	defer f.Close()
	var s, a, n unix.Stat_t
	if unix.Fstat(fd, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Uid != uid || s.Gid != gid || s.Mode&07777 != mode || s.Nlink != 1 || s.Size < 0 || s.Size > int64(max) {
		return zero, fileIdentity{}, ErrDrift
	}
	h := sha256.New()
	count, e := io.Copy(h, io.LimitReader(f, int64(max)+1))
	if e != nil || count != s.Size || unix.Fstat(fd, &a) != nil || fileIdentityOf(s) != fileIdentityOf(a) || unix.Fstatat(parent, filepath.Base(p), &n, unix.AT_SYMLINK_NOFOLLOW) != nil || fileIdentityOf(s) != fileIdentityOf(n) || !sameParent(p, parent) {
		return zero, fileIdentity{}, ErrDrift
	}
	copy(zero[:], h.Sum(nil))
	return zero, fileIdentityOf(s), nil
}
