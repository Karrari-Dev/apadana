//go:build linux

package wgpolicykernel

import (
	"debug/elf"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

type toolProfile struct {
	stat   unix.Stat_t
	digest [32]byte
}

func executableELF(reader io.ReaderAt) bool {
	f, err := elf.NewFile(reader)
	if err != nil {
		return false
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Machine != elf.EM_X86_64 || f.Version != elf.EV_CURRENT || f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN || f.Entry == 0 {
		return false
	}
	executable := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			if p.Flags&elf.PF_W != 0 || p.Filesz == 0 {
				return false
			}
			executable = true
		}
	}
	return executable
}

func openToolProfile(path string, expected *toolProfile) (*os.File, toolProfile, error) {
	if safeTool(path) != nil {
		return nil, toolProfile{}, ErrUnsupported
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, toolProfile{}, ErrUnsupported
	}
	f := os.NewFile(uintptr(fd), "qualified-policy-tool")
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || !validTCProfileStat(before) || !executableELF(f) {
		return nil, toolProfile{}, ErrUnsupported
	}
	sum, n, err := hashTCProfile(f)
	if err != nil || n != before.Size || unix.Fstat(fd, &after) != nil || !sameTCProfileStat(before, after) {
		return nil, toolProfile{}, ErrUnsupported
	}
	profile := toolProfile{stat: after, digest: sum}
	if expected != nil && (!sameTCProfileStat(expected.stat, profile.stat) || expected.digest != profile.digest) {
		return nil, toolProfile{}, ErrUnsupported
	}
	ok = true
	return f, profile, nil
}

func qualifyTools() (map[string]toolProfile, error) {
	profiles := make(map[string]toolProfile, len(toolPaths))
	for name, path := range toolPaths {
		f, profile, err := openToolProfile(path, nil)
		if err != nil {
			return nil, err
		}
		if f.Close() != nil {
			return nil, ErrUnsupported
		}
		profiles[name] = profile
	}
	return profiles, nil
}

func supportedPSched(raw []byte) bool {
	fields := strings.Fields(string(raw))
	return len(fields) == 4 && fields[0] == "000003e8" && fields[1] == "00000040" && fields[2] == "000f4240" && fields[3] == "3b9aca00"
}

func verifyPSched() error {
	f, err := os.Open("/proc/net/psched")
	if err != nil {
		return ErrUnsupported
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil || len(raw) > 128 || !supportedPSched(raw) {
		return ErrUnsupported
	}
	return nil
}
