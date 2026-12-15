//go:build linux

package l2tp

import (
	"os"
	"path/filepath"

	"apadana.local/apadana/internal/domain/command"
	"golang.org/x/sys/unix"
)

func ClearExitedLiveMarker(name, pid string) {
	clearExitedLiveMarker(ProductDirectory, "/proc", name, pid)
}

func clearExitedLiveMarker(root, proc, name, pid string) {
	if !command.ValidLoginName(name) || !canonicalID(pid) {
		return
	}
	lock, err := os.Open(filepath.Join(root, "live.lock"))
	if err != nil {
		return
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return
	}
	if _, err := os.Stat(filepath.Join(proc, "self")); err != nil {
		return
	}
	if _, err := os.Lstat(filepath.Join(proc, pid)); !os.IsNotExist(err) {
		return
	}
	_ = os.Remove(filepath.Join(root, "live", name, pid))
}
