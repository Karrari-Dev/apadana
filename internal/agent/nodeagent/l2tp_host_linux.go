//go:build linux

package nodeagent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"time"

	"apadana.local/apadana/internal/protocols/l2tp"
)

func publishNodeChap(block string) error {
	ppp := filepath.Dir(nodeChapPath)
	info, err := os.Lstat(ppp)
	if os.IsNotExist(err) {
		if err = os.Mkdir(ppp, 0755); err != nil {
			return err
		}
		info, err = os.Lstat(ppp)
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errString("node command failed")
	}
	existing, err := readRegular(nodeChapPath)
	if err != nil {
		return err
	}
	merged, err := mergeNodeChap(existing, []byte(block))
	if err != nil {
		return err
	}
	if err = os.MkdirAll(nodeL2TPDir, 0700); err != nil {
		return err
	}
	if bytes.Equal(existing, merged) {
		if len(existing) > 0 {
			if err = os.Chmod(nodeChapPath, 0600); err != nil {
				return err
			}
		}
	} else if err = atomicMode(nodeChapPath, merged, 0600); err != nil {
		return err
	}
	if have, err := readRegular(nodeChapCopy); err == nil && have != nil && bytes.Equal(have, []byte(block)) {
		return nil
	}
	return atomicMode(nodeChapCopy, []byte(block), 0600)
}

func plantNodeIPsec() error {
	if err := os.MkdirAll("/etc/strongswan.d/charon", 0755); err != nil {
		return err
	}
	current, err := readRegular(nodeStrokePath)
	if err != nil {
		return err
	}
	if strokeNeedsWrite(current) {
		if err = atomicMode(nodeStrokePath, nodeStroke(), 0644); err != nil {
			return err
		}
	}
	if err = os.MkdirAll("/etc/apparmor.d/local", 0755); err != nil {
		return err
	}
	body, err := readRegular(nodeAppArmorPath)
	if err != nil {
		return err
	}
	if !appArmorNeedsLine(body) {
		return nil
	}
	if len(body) > 0 && !bytes.HasSuffix(body, []byte("\n")) {
		body = append(body, '\n')
	}
	body = append(body, nodeAppArmorAllow()...)
	if err = atomicMode(nodeAppArmorPath, body, 0644); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_ = run(ctx, "systemctl", "reload", "apparmor.service")
	return nil
}

func writeNodeIPsec(psk []byte) error {
	if !l2tp.IPsecConfigAccepted(nodeIPsecConfig()) {
		return errString("node command failed")
	}
	secrets, err := l2tp.IPsecSecrets(psk)
	if err != nil {
		return err
	}
	defer clear(secrets)
	if err = os.MkdirAll(nodeL2TPDir, 0700); err != nil {
		return err
	}
	if err = atomicMode(nodeIPsecConfPath, nodeIPsecConfig(), 0600); err != nil {
		return err
	}
	if err = atomicMode(nodeIPsecPSK, psk, 0600); err != nil {
		return err
	}
	if err = atomicMode(nodeIPsecSecrets, secrets, 0600); err != nil {
		return err
	}
	return plantNodeIPsec()
}

func loadNodePSK(typed []byte) ([]byte, error) {
	if len(typed) > 0 {
		return append([]byte(nil), typed...), nil
	}
	body, err := readRegular(nodeIPsecPSK)
	if err != nil {
		return nil, err
	}
	body = bytes.TrimSpace(body)
	if l2tp.HostPSKAccepted(body) {
		return body, nil
	}
	return nil, nil
}

func releaseNodeHostFiles() {
	_ = stripNodeChap()
	_ = os.Remove(nodeStrokePath)
	_ = stripNodeAppArmor()
}

func stripNodeChap() error {
	existing, err := readRegular(nodeChapPath)
	if err != nil || len(existing) == 0 {
		return err
	}
	outside, drop, err := chapWithoutNodeBlock(existing)
	if err != nil || bytes.Equal(outside, existing) && !drop {
		return err
	}
	if drop {
		return os.Remove(nodeChapPath)
	}
	return atomicMode(nodeChapPath, outside, 0600)
}

func stripNodeAppArmor() error {
	body, err := readRegular(nodeAppArmorPath)
	if err != nil || len(body) == 0 || !bytes.Contains(body, bytes.TrimRight(nodeAppArmorAllow(), "\n")) {
		return err
	}
	next := stripMarkedLine(body, nodeAppArmorAllow())
	if len(next) == 0 {
		return os.Remove(nodeAppArmorPath)
	}
	return atomicMode(nodeAppArmorPath, next, 0644)
}

func readRegular(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errString("node command failed")
	}
	return os.ReadFile(path)
}

func atomicMode(path string, body []byte, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errString("node command failed")
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	tmp := path + ".apadana-tmp"
	tmpInfo, statErr := os.Lstat(tmp)
	if statErr == nil && (tmpInfo.Mode()&os.ModeSymlink != 0 || !tmpInfo.Mode().IsRegular()) {
		return errString("node command failed")
	}
	if err = os.WriteFile(tmp, body, mode); err != nil {
		return err
	}
	if err = os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, mode)
}
