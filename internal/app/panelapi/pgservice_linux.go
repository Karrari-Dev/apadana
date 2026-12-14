//go:build linux

package panelapi

import (
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

func fixedPGService() (string, func(), error) {
	fd, err := unix.MemfdCreate("apadana-pg-fixed-service", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return "", nil, ErrConfig
	}
	f := os.NewFile(uintptr(fd), "anonymous-fixed-pg-service")
	var once sync.Once
	closeFile := func() { once.Do(func() { _ = f.Close() }) }
	fail := func() (string, func(), error) { closeFile(); return "", nil, ErrConfig }
	const content = "[apadana-fixed-peer]\n"
	if n, err := f.WriteString(content); err != nil || n != len(content) {
		return fail()
	}
	const seals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		return fail()
	}
	got, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || got != seals {
		return fail()
	}
	return "service=apadana-fixed-peer servicefile=/proc/self/fd/" + strconv.Itoa(fd), closeFile, nil
}
