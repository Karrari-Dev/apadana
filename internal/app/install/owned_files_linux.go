//go:build linux

package install

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type upgradeState struct {
	installState
	originalReceipt []byte
}

func (s *upgradeState) clear()             { s.installState.clear(); clear(s.originalReceipt) }
func (s *upgradeState) receiptSHA() string { return hexBytesHash(s.originalReceipt) }

func readUpgradeState() (upgradeState, error) {
	var s upgradeState
	seed, err := privateInput(stateDirectory+"/receipt.seed", 32)
	defer clear(seed)
	if err != nil || len(seed) != 32 {
		return s, ErrDrift
	}
	copy(s.seed[:], seed)
	raw, err := privateInput(stateDirectory+"/ownership.json", maxOwnershipFileBytes)
	if err != nil {
		s.clear()
		return upgradeState{}, err
	}
	s.own, err = readOwnership(raw, s.seed)
	if err != nil {
		clear(raw)
		s.clear()
		return upgradeState{}, err
	}
	s.originalReceipt = raw
	_, s.receipt, err = hashRegular(stateDirectory+"/ownership.json", 0, 0, 0600, maxOwnershipFileBytes)
	if err != nil {
		s.clear()
		return upgradeState{}, err
	}
	return s, nil
}

func persistentUpgradeOwnership(ctx context.Context, s *installState) (ownership, error) {
	view := s.own
	view.Files = append([]ownedFile(nil), s.own.Files...)
	view.Directories = nil
	for _, d := range s.own.Directories {
		if err := checkContext(ctx); err != nil {
			return ownership{}, err
		}
		handled, err := runtimeDirectoryOverride(s, d.Path, d.Mode, d.UID, d.GID)
		if err != nil {
			return ownership{}, err
		}
		if !handled {
			view.Directories = append(view.Directories, d)
		}
	}
	return view, nil
}

func verifyUpgradeFiles(ctx context.Context, o ownership) error {
	for _, d := range o.Directories {
		if err := checkContext(ctx); err != nil {
			return err
		}
		parent, err := openParent(d.Path)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		err = unix.Fstatat(parent, filepath.Base(d.Path), &st, unix.AT_SYMLINK_NOFOLLOW)
		unix.Close(parent)
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != d.Device || st.Ino != d.Inode || st.Mode&07777 != d.Mode || st.Uid != d.UID || st.Gid != d.GID {
			return ErrDrift
		}
	}
	for path, record := range upgradeVerificationFiles(o) {
		if err := checkContext(ctx); err != nil {
			return err
		}
		if _, err := os.Lstat(path); err != nil {
			return ErrDrift
		}
		h, _, err := hashRegular(path, record.UID, record.GID, record.Mode, 64<<20)
		if err != nil {
			return err
		}
		if hexBytes(h[:]) != record.SHA256 {
			return ErrDrift
		}
	}
	return nil
}

func upgradeVerificationFiles(o ownership) map[string]ownedFile {
	paths := make(map[string]ownedFile, len(o.Files))
	for _, f := range o.Files {
		paths[f.Path] = f
	}
	return paths
}

func readUpgradeOwned(o ownership, path string, max int) ([]byte, error) {
	record, ok := upgradeOwned(o, path)
	if !ok {
		return nil, ErrConflict
	}
	h, id, err := hashRegular(path, record.UID, record.GID, record.Mode, max)
	if err != nil {
		return nil, err
	}
	if hexBytes(h[:]) != record.SHA256 {
		return nil, ErrDrift
	}
	parent, err := openParent(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrDrift
	}
	f := os.NewFile(uintptr(fd), "upgrade-owned")
	defer f.Close()
	var before, after, current unix.Stat_t
	if unix.Fstat(fd, &before) != nil || fileIdentityOf(before) != id {
		return nil, ErrDrift
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(b) > max || int64(len(b)) != id.size || unix.Fstat(fd, &after) != nil || fileIdentityOf(after) != id || unix.Fstatat(parent, filepath.Base(path), &current, unix.AT_SYMLINK_NOFOLLOW) != nil || fileIdentityOf(current) != id || !sameParent(path, parent) || hexBytesHash(b) != hexBytes(h[:]) {
		clear(b)
		return nil, ErrDrift
	}
	return b, nil
}

func publishUpgradeOwnership(ctx context.Context, s *upgradeState, next ownership) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if next.Revision == s.own.Revision {
		next.Revision++
	}
	if next.Revision != s.own.Revision+1 {
		return ErrConflict
	}
	raw, err := signOwnership(next, s.seed)
	defer clear(raw)
	if err != nil {
		return err
	}
	id, err := atomicFile(stateDirectory+"/ownership.json", raw, 0600, 0, 0, &s.receipt)
	if err != nil {
		return err
	}
	s.own, s.receipt = next, id
	return nil
}

func upgradeRunningBinary() ([]byte, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, ErrDependency
	}
	f, err := trustedExecutable(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(int(f.Fd()), &before) != nil || before.Nlink != 1 || before.Size > 64<<20 {
		return nil, ErrDrift
	}
	var actual unix.Stat_t
	if unix.Stat("/proc/self/exe", &actual) != nil || actual.Dev != before.Dev || actual.Ino != before.Ino {
		return nil, ErrDrift
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<20+1))
	if err != nil || int64(len(b)) != before.Size || unix.Fstat(int(f.Fd()), &after) != nil || fileIdentityOf(before) != fileIdentityOf(after) {
		clear(b)
		return nil, ErrDrift
	}
	return b, nil
}

func upgradeRolesStopped(ctx context.Context) error {
	return productRolesStopped(ctx, false)
}

func productRolesStopped(ctx context.Context, allowServe bool) error {
	entries, err := os.ReadDir("/proc")
	if err != nil || len(entries) > 65536 {
		return ErrStorage
	}
	for _, entry := range entries {
		if err := checkContext(ctx); err != nil {
			return err
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == os.Getpid() {
			continue
		}
		f, err := os.Open("/proc/" + entry.Name() + "/cmdline")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return ErrBusy
		}
		raw, err := io.ReadAll(io.LimitReader(f, 8193))
		f.Close()
		if err != nil {
			return ErrBusy
		}
		args := bytes.Split(raw, []byte{0})
		if len(args) < 2 {
			continue
		}
		if string(args[0]) != productBinary && !strings.HasPrefix(string(args[0]), "/opt/apadana-go-preview") {
			continue
		}
		if len(raw) > 8192 {
			return ErrBusy
		}
		if roleMustStop(string(args[1]), allowServe) {
			return ErrBusy
		}
	}
	return nil
}

func flushUpgradeFile(path string, record ownedFile) error {
	h, id, err := hashRegular(path, record.UID, record.GID, record.Mode, 64<<20)
	if err != nil || hexBytes(h[:]) != record.SHA256 {
		return ErrDrift
	}
	parent, err := openParent(path)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return ErrDrift
	}
	defer unix.Close(fd)
	var before, after, current unix.Stat_t
	if unix.Fstat(fd, &before) != nil || fileIdentityOf(before) != id || unix.Fsync(fd) != nil || unix.Fsync(parent) != nil || unix.Fstat(fd, &after) != nil || fileIdentityOf(after) != id || unix.Fstatat(parent, filepath.Base(path), &current, unix.AT_SYMLINK_NOFOLLOW) != nil || fileIdentityOf(current) != id || !sameParent(path, parent) {
		return ErrPartial
	}
	return nil
}

func confirmCompletedUpgradeFile(ctx context.Context, path string, target upgradeFile) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if target.After == nil {
		return ErrInvalid
	}
	return flushUpgradeFile(path, *target.After)
}

func applyUpgradeFile(ctx context.Context, path string, target upgradeFile, data []byte) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if target.After == nil {
		return ErrInvalid
	}
	if hexBytesHash(data) != target.After.SHA256 {
		return ErrDrift
	}
	h, id, err := hashRegular(path, target.Before.UID, target.Before.GID, target.Before.Mode, 64<<20)
	if err != nil {
		return err
	}
	if hexBytes(h[:]) == target.After.SHA256 {
		return flushUpgradeFile(path, *target.After)
	}
	if hexBytes(h[:]) != target.Before.SHA256 {
		return ErrDrift
	}
	_, err = atomicFile(path, data, target.After.Mode, target.After.UID, target.After.GID, &id)
	return err
}
