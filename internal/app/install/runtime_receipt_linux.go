//go:build linux

package install

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func runtimeStatePath() string { return stateDirectory + "/runtime-directories.json" }

func loadRuntimeOwnership(s *installState) (runtimeOwnership, *fileIdentity, error) {
	if _, e := os.Lstat(runtimeStatePath()); e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return runtimeOwnership{}, nil, os.ErrNotExist
		}
		return runtimeOwnership{}, nil, ErrStorage
	}
	raw, e := privateInput(runtimeStatePath(), 8192)
	if e != nil {
		return runtimeOwnership{}, nil, e
	}
	r, e := openRuntimeOwnership(raw, s.seed)
	clear(raw)
	if e != nil {
		return r, nil, e
	}
	_, id, e := hashRegular(runtimeStatePath(), 0, 0, 0600, 8192)
	return r, &id, e
}

func saveRuntimeOwnership(s *installState, r runtimeOwnership, old *fileIdentity) (*fileIdentity, error) {
	raw, e := sealRuntimeOwnership(r, s.seed)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	id, e := atomicFile(runtimeStatePath(), raw, 0600, 0, 0, old)
	return &id, e
}

func runtimeExpected(s *installState) []ownedDirectory {
	return []ownedDirectory{{Path: "/run/apadana", Mode: 0755}, {Path: postgresSocket, Mode: 0755, UID: s.own.PostgresUID, GID: s.own.PostgresGID}}
}

func observeRuntimeDirectory(expected ownedDirectory) (ownedDirectory, error) {
	parent, e := openParent(expected.Path)
	if e != nil {
		return ownedDirectory{}, e
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if unix.Fstatat(parent, filepath.Base(expected.Path), &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != expected.Mode || st.Uid != expected.UID || st.Gid != expected.GID {
		return ownedDirectory{}, ErrDrift
	}
	expected.Device, expected.Inode = uint64(st.Dev), st.Ino
	return expected, nil
}

func verifyRuntimeRecord(s *installState, r runtimeOwnership) error {
	if !validRuntimeOwnership(r) {
		return ErrDrift
	}
	for _, expected := range runtimeExpected(s) {
		actual, e := observeRuntimeDirectory(expected)
		if e != nil {
			return e
		}
		found := false
		for _, recorded := range r.Directories {
			if recorded.Path == expected.Path {
				found = recorded == actual
			}
		}
		if !found {
			return ErrDrift
		}
	}
	return nil
}

func archiveRuntimeOwnership(s *installState, old runtimeOwnership) error {
	raw, e := sealRuntimeOwnership(old, s.seed)
	if e != nil {
		return e
	}
	defer clear(raw)
	path := stateDirectory + "/runtime-directories-" + old.BootID + ".json"
	if _, e = os.Lstat(path); e == nil {
		known, er := privateInput(path, 8192)
		defer clear(known)
		if er != nil || !bytes.Equal(known, raw) {
			return ErrDrift
		}
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return ErrStorage
	}
	_, e = atomicFile(path, raw, 0600, 0, 0, nil)
	return e
}

func refreshRuntimeOwnership(s *installState, current, previous string) error {
	if !uuid(current) || previous != "" && (!uuid(previous) || previous == current) {
		return ErrInvalid
	}
	r, old, e := loadRuntimeOwnership(s)
	if errors.Is(e, os.ErrNotExist) {

		r = runtimeOwnership{Version: 1, BootID: current, Phase: "complete"}
		for _, d := range s.own.Directories {
			if runtimeDirectoryPath(d.Path) {
				r.Directories = append(r.Directories, d)
			}
		}
		if !validRuntimeOwnership(r) {
			return ErrDrift
		}
		if previous == "" {
			if e = verifyRuntimeRecord(s, r); e != nil {
				return e
			}
			_, e = saveRuntimeOwnership(s, r, nil)
			return e
		}
		r.BootID = previous
	} else if e != nil {
		return e
	} else if r.BootID == current {
		if e = verifyRuntimeRecord(s, r); e != nil {
			return e
		}
		if r.Phase == "complete" {
			return nil
		}
		r.Phase = "complete"
		_, e = saveRuntimeOwnership(s, r, old)
		return e
	}
	if previous == "" || r.BootID != previous || r.Phase != "complete" {
		return ErrPartial
	}
	if e = archiveRuntimeOwnership(s, r); e != nil {
		return e
	}
	next := runtimeOwnership{Version: 1, BootID: current, PreviousBootID: previous, Phase: "planned"}
	for _, expected := range runtimeExpected(s) {
		observed, er := observeRuntimeDirectory(expected)
		if er != nil {
			return er
		}
		next.Directories = append(next.Directories, observed)
	}
	old, e = saveRuntimeOwnership(s, next, old)
	if e != nil {
		return e
	}
	if e = verifyRuntimeRecord(s, next); e != nil {
		return e
	}
	next.Phase = "complete"
	_, e = saveRuntimeOwnership(s, next, old)
	return e
}

func runtimeDirectoryOverride(s *installState, path string, mode, uid, gid uint32) (bool, error) {
	if !runtimeDirectoryPath(path) {
		return false, nil
	}
	r, _, e := loadRuntimeOwnership(s)
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	if e != nil {
		return true, e
	}
	boot, e := currentBoot()
	if e != nil || r.BootID != boot || r.Phase != "complete" {
		return true, ErrDrift
	}
	for _, recorded := range r.Directories {
		if recorded.Path == path {
			if recorded.Mode != mode || recorded.UID != uid || recorded.GID != gid {
				return true, ErrDrift
			}
			actual, er := observeRuntimeDirectory(recorded)
			if er != nil || actual != recorded {
				return true, ErrDrift
			}
			return true, nil
		}
	}
	return true, ErrDrift
}

func verifyPersistentDirectories(s *installState) error {
	for _, known := range s.own.Directories {
		if runtimeDirectoryPath(known.Path) {
			continue
		}
		parent, e := openParent(known.Path)
		if e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstatat(parent, filepath.Base(known.Path), &st, unix.AT_SYMLINK_NOFOLLOW)
		unix.Close(parent)
		if e != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != known.Device || st.Ino != known.Inode || st.Mode&07777 != known.Mode || st.Uid != known.UID || st.Gid != known.GID {
			return ErrDrift
		}
	}
	return nil
}
