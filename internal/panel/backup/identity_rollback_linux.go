//go:build linux

package backup

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"apadana.local/apadana/internal/platform/atomicfile"
)

const absentRecord = "APADANA.absent"

func identitySnapshotPath(runtimeDir, job string) string {
	return filepath.Join(workDir(runtimeDir), job+".identity.tar")
}

func captureIdentity(archive, root, dest string) error {
	info, err := os.Lstat(archive)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return ErrArchive
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".*")
	if err != nil {
		return ErrFailed
	}
	name := tmp.Name()
	tw := tar.NewWriter(tmp)
	seen := map[string]bool{}
	err = readIdentity(archive, func(rel string, hdr *tar.Header, _ []byte) error {
		if hdr.Typeflag == tar.TypeDir || outputTree(rel) || strings.HasPrefix(rel, "var/lib/apadana/api/ssl") || seen[rel] {
			return nil
		}
		seen[rel] = true
		target := filepath.Join(root, rel)
		got, statErr := os.Lstat(target)
		if os.IsNotExist(statErr) {
			return tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: 0o600, Format: tar.FormatPAX, PAXRecords: map[string]string{absentRecord: "1"}})
		}
		if statErr != nil || !got.Mode().IsRegular() {
			return ErrFailed
		}
		body, readErr := os.ReadFile(target)
		if readErr != nil {
			return ErrFailed
		}
		uid, gid := ownerOf(got)
		if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: int64(got.Mode().Perm()), Uid: uid, Gid: gid, Size: int64(len(body)), Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	})
	if closeErr := tw.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, dest)
	}
	if err != nil {
		_ = os.Remove(name)
		if errors.Is(err, ErrArchive) {
			return ErrArchive
		}
		return ErrFailed
	}
	return nil
}

func revertIdentity(snapshot, root string) error {
	f, err := os.Open(snapshot)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrFailed
	}
	defer f.Close()
	tr := tar.NewReader(f)
	failed := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrFailed
		}
		rel, ok := safeRel(hdr.Name)
		if !ok || !AllowedIdentity(rel) {
			failed = true
			continue
		}
		target := filepath.Join(root, rel)
		if hdr.PAXRecords[absentRecord] == "1" {
			if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				failed = true
			}
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return ErrFailed
		}
		if got, err := os.Lstat(target); err == nil && got.Mode()&os.ModeSymlink != 0 {
			failed = true
			continue
		}
		if err := atomicfile.Write(target, body, os.FileMode(hdr.Mode)&0o777); err != nil {
			failed = true
			continue
		}
		if err := os.Lchown(target, hdr.Uid, hdr.Gid); err != nil {
			failed = true
		}
	}
	if failed {
		return ErrFailed
	}
	return nil
}

func ownerOf(info os.FileInfo) (int, int) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return int(stat.Uid), int(stat.Gid)
}
