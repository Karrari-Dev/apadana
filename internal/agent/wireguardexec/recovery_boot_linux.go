//go:build linux

package wireguardexec

import (
	"io"
	"os"

	"apadana.local/apadana/internal/domain/command"
)

func recoveryBootID() (string, error) {
	f, err := os.Open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", ErrNative
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 38))
	if err != nil || len(raw) != 37 || raw[36] != '\n' || !command.ValidID(string(raw[:36])) {
		return "", ErrNative
	}
	return string(raw[:36]), nil
}
