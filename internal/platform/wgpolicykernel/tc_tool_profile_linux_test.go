//go:build linux

package wgpolicykernel

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"golang.org/x/sys/unix"
)

type tcProfileBrokenReader struct{}

func (tcProfileBrokenReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic read failure")
}

func TestKernelTCProfileHashBound(t *testing.T) {
	for _, name := range []string{"complete", "read-error", "oversize"} {
		t.Run(name, func(t *testing.T) {
			data := []byte("synthetic public tool fixture, not a qualified executable")
			var reader io.Reader = bytes.NewReader(data)
			if name == "read-error" {
				reader = tcProfileBrokenReader{}
			}
			if name == "oversize" {
				reader = io.LimitReader(&tcProfileRepeatingReader{}, maxTCProfileBytes+1)
			}
			sum, n, err := hashTCProfile(reader)
			if name == "complete" {
				if err != nil || n != int64(len(data)) || sum != sha256.Sum256(data) {
					t.Fatal("bounded hash or profile distinction changed")
				}
			} else if err == nil || sum != ([32]byte{}) {
				t.Fatal("failed/oversized hash returned proof")
			}
		})
	}
}

type tcProfileRepeatingReader struct{}

func (*tcProfileRepeatingReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestKernelTCProfileMetadata(t *testing.T) {
	for _, name := range []string{"qualified", "nonroot", "hardlink", "symlink", "fifo", "not-executable", "writable", "empty", "oversize"} {
		t.Run(name, func(t *testing.T) {
			s := unix.Stat_t{Mode: unix.S_IFREG | 0755, Uid: 0, Nlink: 1, Size: 100}
			switch name {
			case "nonroot":
				s.Uid = 1000
			case "hardlink":
				s.Nlink = 2
			case "symlink":
				s.Mode = unix.S_IFLNK | 0777
			case "fifo":
				s.Mode = unix.S_IFIFO | 0600
			case "not-executable":
				s.Mode = unix.S_IFREG | 0600
			case "writable":
				s.Mode |= 0020
			case "empty":
				s.Size = 0
			case "oversize":
				s.Size = maxTCProfileBytes + 1
			}
			if validTCProfileStat(s) != (name == "qualified") {
				t.Fatal("unsafe executable metadata accepted")
			}
		})
	}
}

func TestKernelTCProfileMetadataChange(t *testing.T) {
	for _, name := range []string{"unchanged", "inode", "size", "mtime", "ctime", "mode"} {
		t.Run(name, func(t *testing.T) {
			before := unix.Stat_t{Mode: unix.S_IFREG | 0755, Uid: 0, Nlink: 1, Size: 100, Ino: 7, Dev: 2}
			after := before
			switch name {
			case "inode":
				after.Ino++
			case "size":
				after.Size++
			case "mtime":
				after.Mtim.Nsec++
			case "ctime":
				after.Ctim.Nsec++
			case "mode":
				after.Mode ^= 0100
			}
			if sameTCProfileStat(before, after) != (name == "unchanged") {
				t.Fatal("changing tool inode accepted as stable")
			}
		})
	}
}
