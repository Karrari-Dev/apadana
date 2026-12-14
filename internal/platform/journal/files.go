package journal

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func prepareDirectory(path string) (string, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) || strings.HasPrefix(path, `\\`) {
		return "", ErrUnsafePath
	}
	dir := filepath.Clean(path)
	if filepath.Dir(dir) == dir {
		return "", ErrUnsafePath
	}

	if err := checkDirectoryChain(filepath.Dir(dir), false); err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	} else if err == nil {
		if err := syncDirectory(filepath.Dir(dir)); err != nil {
			return "", err
		}
	}
	if err := checkDirectoryChain(dir, true); err != nil {
		return "", err
	}
	return dir, nil
}

func checkDirectoryChain(path string, privateLeaf bool) error {
	leaf := true
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrUnsafePath
		}
		if err := verifyDirectoryInfo(info, privateLeaf && leaf); err != nil {
			return err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
		leaf = false
	}
}

func checkStoreFiles(dir string) error {
	for _, name := range []string{lockName, databaseName, databaseName + "-wal", databaseName + "-shm", databaseName + "-journal"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return ErrUnsafePath
		}
		if err := verifyFileInfo(info); err != nil {
			return err
		}
		if err := verifyExistingHandle(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func verifyOpenedFile(path string, file *os.File) error {
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !opened.Mode().IsRegular() || !os.SameFile(opened, current) {
		return ErrUnsafePath
	}
	if err := verifyFileInfo(opened); err != nil {
		return err
	}
	return verifyHandle(file)
}
