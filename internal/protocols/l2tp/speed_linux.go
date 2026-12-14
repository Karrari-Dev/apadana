//go:build linux

package l2tp

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

func ApplySpeed(dir, name string, kbps *int64) error {
	if !exactProductDir(dir) || !command.ValidLoginName(name) {
		return ErrInvalid
	}
	if kbps != nil && (*kbps < 0 || *kbps > 100000000) {
		return ErrInvalid
	}
	if kbps != nil && *kbps == 0 {
		kbps = nil
	}
	ifaces, err := recordedIfaces(name)
	if err != nil || len(ifaces) == 0 {
		return err
	}
	var first error
	for _, iface := range ifaces {
		if err = applyIfaceSpeed(iface, kbps); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func applyIfaceSpeed(iface string, kbps *int64) error {
	commands, err := speedCommands(iface, kbps)
	if err != nil {
		return err
	}
	if !livePPP(iface) {
		return nil
	}
	for _, args := range commands {
		if args[0] == "qdisc" && args[1] == "add" && args[len(args)-1] == "ingress" && ingressPresent(iface) {
			continue
		}
		if args[0] == "qdisc" && args[1] == "replace" && htbPresent(iface) {
			continue
		}
		if args[1] == "del" {
			if err = runTCOptional(args...); err != nil {
				return err
			}
			continue
		}
		if err = runTC(args...); err != nil && args[0] == "filter" {
			add := append([]string{"filter", "add"}, args[2:]...)
			err = runTC(add...)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func recordedIfaces(name string) ([]string, error) {
	path := filepath.Join(ProductDirectory, "calls", name)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInvalid
	}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, ErrInvalid
		}
		var out []string
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			body, err := os.ReadFile(filepath.Join(path, entry.Name()))
			if err != nil {
				return nil, ErrInvalid
			}
			iface, ok := callIface(body)
			pid, pidOK := pidLine(body)
			if ok && pidOK && recordedCallAlive(filepath.Join(path, entry.Name()), pid) {
				out = append(out, iface)
			}
		}
		return out, nil
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalid
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrInvalid
	}
	iface, ok := callIface(body)
	if !ok {
		return nil, nil
	}
	return []string{iface}, nil
}

func livePPP(iface string) bool {
	if !pppIface(iface) {
		return false
	}
	body, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "type"))
	return err == nil && strings.TrimSpace(string(body)) == "512"
}

func htbPresent(iface string) bool {
	out, err := tcCombined("qdisc", "show", "dev", iface)
	defer clear(out)
	return err == nil && bytes.Contains(out, []byte("htb 1:"))
}

func ingressPresent(iface string) bool {
	out, err := tcCombined("qdisc", "show", "dev", iface)
	defer clear(out)
	return err == nil && bytes.Contains(out, []byte("ingress"))
}

func runTC(args ...string) error {
	out, err := tcCombined(args...)
	clear(out)
	if err != nil {
		return ErrDaemon
	}
	return nil
}

func runTCOptional(args ...string) error {
	out, err := tcCombined(args...)
	text := string(out)
	clear(out)
	if err == nil {
		return nil
	}
	if strings.Contains(text, "No such") || strings.Contains(text, "Cannot find") || strings.Contains(text, "not found") || strings.Contains(text, "Invalid handle") || strings.Contains(text, "handle of zero") {
		return nil
	}
	return ErrDaemon
}

func tcCombined(args ...string) ([]byte, error) {
	cmd := exec.Command("tc", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}
