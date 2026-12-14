//go:build linux

package journal

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func verifyDirectoryInfo(info os.FileInfo, private bool) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrUnsafePath
	}
	uid := uint32(os.Geteuid())
	if private {
		if stat.Uid != uid || info.Mode().Perm()&077 != 0 || info.Mode().Perm()&0700 != 0700 {
			return ErrUnsafePath
		}
	} else {
		if stat.Uid != 0 && stat.Uid != uid {
			return ErrUnsafePath
		}
		if info.Mode().Perm()&022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return ErrUnsafePath
		}
	}
	return nil
}

func verifyFileInfo(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm()&077 != 0 {
		return ErrUnsafePath
	}
	return nil
}

func verifyHandle(_ *os.File) error       { return nil }
func verifyExistingHandle(_ string) error { return nil }

func openPrivateFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrUnsafePath
		}
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if err := verifyOpenedFile(path, file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func lockOwner(file *os.File) error {
	err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return ErrLocked
	}
	return err
}

func unlockOwner(file *os.File) error { return unix.Flock(int(file.Fd()), unix.LOCK_UN) }

func syncDirectory(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}
