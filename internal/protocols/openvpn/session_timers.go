package openvpn

import (
	"errors"
	"os"
	"strings"

	"apadana.local/apadana/internal/platform/atomicfile"
)

const ManagedSessionTimers = "ping 3\nping-restart 10\npush \"ping 3\"\npush \"ping-restart 30\"\n"

func migrateSessionTimers(text string) string {
	rows := strings.SplitAfter(text, "\n")
	legacy := -1
	for i, row := range rows {
		fields := strings.Fields(row)
		if len(fields) == 0 {
			continue
		}
		switch strings.TrimPrefix(fields[0], "--") {
		case "keepalive":
			if legacy != -1 || len(fields) != 3 || fields[1] != "10" || fields[2] != "30" {
				return text
			}
			legacy = i
		case "ping", "ping-restart", "ping-exit":
			return text
		case "push":
			if len(fields) > 1 {
				switch strings.TrimLeft(fields[1], "\"'") {
				case "ping", "ping-restart", "ping-exit":
					return text
				}
			}
		}
	}
	if legacy == -1 {
		return text
	}
	rows[legacy] = ManagedSessionTimers
	return strings.Join(rows, "")
}

func UpgradeManagedSessionTimers(path string, restart func() error) error {
	file, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !file.Mode().IsRegular() || file.Size() < 1 || file.Size() > 8192 {
		return ErrInvalid
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	next := migrateSessionTimers(string(body))
	if next == string(body) {
		return nil
	}
	if err = atomicfile.Write(path, []byte(next), file.Mode().Perm()); err != nil {
		return err
	}
	if restart == nil {
		return nil
	}
	if err = restart(); err != nil {
		if restoreErr := atomicfile.Write(path, body, file.Mode().Perm()); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return errors.Join(err, restart())
	}
	return nil
}
