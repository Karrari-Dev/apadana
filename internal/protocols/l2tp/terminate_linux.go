//go:build linux

package l2tp

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"apadana.local/apadana/internal/domain/command"
)

func TerminateCall(pid int) error {
	if pid < 2 {
		return ErrInvalid
	}
	names, err := os.ReadDir(filepath.Join(ProductDirectory, "calls"))
	if err != nil && !os.IsNotExist(err) {
		return ErrInvalid
	}
	for _, entry := range names {
		if entry.IsDir() && command.ValidLoginName(entry.Name()) {
			captureFinal(entry.Name(), pid)
		}
	}
	return endCall(pid)
}

func endCall(pid int) error {
	args, err := commandArgs(pid)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return ErrDaemon
	}
	if !pppdCommandAccepted(args) {
		return ErrInvalid
	}
	if err = syscall.Kill(pid, syscall.SIGTERM); err != nil && err != syscall.ESRCH {
		return ErrDaemon
	}
	return nil
}

func captureFinal(name string, pid int) bool {
	id := strconv.Itoa(pid)
	body, err := os.ReadFile(filepath.Join(ProductDirectory, "calls", name, id))
	if err != nil {
		return false
	}
	recorded, ok := pidLine(body)
	iface, ifaceOK := callIface(body)
	if !ok || !ifaceOK || recorded != pid {
		return false
	}
	upload, download, err := readIfaceUsage(iface)
	if err != nil {
		return false
	}
	return writeFinal(name, id, upload, download) == nil
}

func writeFinal(name, id string, upload, download int64) error {
	dir := filepath.Join(ProductDirectory, "final", name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return ErrDaemon
	}
	path := filepath.Join(dir, id)
	if body, err := os.ReadFile(path); err == nil {
		if _, up, down, ok := parseFinal(body); ok && (up > upload || down > download) {
			return nil
		}
	}
	tmp, err := os.CreateTemp(dir, "."+id+"-")
	if err != nil {
		return ErrDaemon
	}
	name2 := tmp.Name()
	_, writeErr := tmp.WriteString(id + " " + strconv.FormatInt(upload, 10) + " " + strconv.FormatInt(download, 10) + "\n")
	closeErr := tmp.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(name2)
		return ErrDaemon
	}
	if err = os.Rename(name2, path); err != nil {
		_ = os.Remove(name2)
		return ErrDaemon
	}
	return nil
}
