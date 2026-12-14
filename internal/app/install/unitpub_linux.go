//go:build linux

package install

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func PublishUnits(ctx context.Context) (UnitPublicationResult, error) {
	if err := checkContext(ctx); err != nil {
		return UnitPublicationResult{}, err
	}
	if os.Geteuid() != 0 {
		return UnitPublicationResult{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	unlock, err := installLock("/run/apadana-install.lock")
	if err != nil {
		return UnitPublicationResult{}, err
	}
	defer unlock()
	state, err := readUpgradeState()
	if err != nil {
		return UnitPublicationResult{}, err
	}
	s := &state
	defer s.clear()
	if !validOwnership(s.own) {
		return UnitPublicationResult{}, ErrDrift
	}
	pg, err := readUpgradeOwned(s.own, unitDirectory+"apadana-postgresql.service", maxInputBytes)
	if err != nil {
		return UnitPublicationResult{}, err
	}
	major, err := postgresUnitMajor(string(pg))
	clear(pg)
	if err != nil {
		return UnitPublicationResult{}, err
	}
	paths, bodies, ok := renderedUnitPaths(major)
	if !ok {
		return UnitPublicationResult{}, ErrInvalid
	}
	result := UnitPublicationResult{ReceiptRevision: s.own.Revision, Replay: true}
	for _, path := range paths {
		rendered := []byte(bodies[path])
		file, ok := upgradeOwned(s.own, path)
		if !ok || !validUnitFile(file, path) {
			return result, ErrDrift
		}
		if file.SHA256 == hexBytesHash(rendered) {
			continue
		}
		current, err := readRegular(path, 0, 0, 0644, 1<<20)
		if err != nil {
			return result, err
		}
		sum := hexBytesHash(current)
		if sum != file.SHA256 && sum != hexBytesHash(rendered) {
			clear(current)
			return result, ErrDrift
		}
		next, err := publishUnit(s.own, path, rendered)
		if err != nil {
			clear(current)
			return result, err
		}
		after, _ := upgradeOwned(next, path)
		if err = applyUpgradeFile(ctx, path, upgradeFile{Before: file, After: &after}, rendered); err != nil {
			clear(current)
			return result, err
		}
		if err = publishUpgradeOwnership(ctx, s, next); err != nil {
			if sum == file.SHA256 {
				if restoreErr := applyUpgradeFile(ctx, path, upgradeFile{Before: after, After: &file}, current); restoreErr != nil {
					clear(current)
					return result, ErrPartial
				}
			}
			clear(current)
			return result, err
		}
		clear(current)
		result.ReceiptRevision, result.Replay = s.own.Revision, false
		result.Published = append(result.Published, filepath.Base(path))
	}
	return result, nil
}

func readRegular(p string, uid, gid, mode uint32, max int) ([]byte, error) {
	parent, err := openParent(p)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, filepath.Base(p), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrDenied
	}
	f := os.NewFile(uintptr(fd), "install-unit")
	defer f.Close()
	var before, after, pathNow unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uid || before.Gid != gid || before.Mode&07777 != mode || before.Nlink != 1 || before.Size < 1 || before.Size > int64(max) {
		return nil, ErrDrift
	}
	body, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || int64(len(body)) != before.Size || len(body) > max || unix.Fstat(fd, &after) != nil || fileIdentityOf(before) != fileIdentityOf(after) || unix.Fstatat(parent, filepath.Base(p), &pathNow, unix.AT_SYMLINK_NOFOLLOW) != nil || fileIdentityOf(before) != fileIdentityOf(pathNow) || !sameParent(p, parent) {
		clear(body)
		return nil, ErrDrift
	}
	return body, nil
}
