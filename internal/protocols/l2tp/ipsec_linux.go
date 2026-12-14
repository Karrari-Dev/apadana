//go:build linux

package l2tp

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	strokeSnippetPath = "/etc/strongswan.d/charon/zz-apadana.conf"
	appArmorLocalPath = "/etc/apparmor.d/local/usr.lib.ipsec.charon"
	charonUnit        = "apadana-charon.service"
)

type IPsec struct{}

func StartIPsec(dir string) (*IPsec, error) {
	if !exactProductDir(dir) || !productReady(dir) {
		return nil, ErrInvalid
	}
	starter := "/usr/lib/ipsec/starter"
	if !regularExecutable(starter) || !regularExecutable("/usr/bin/systemd-run") || !regularExecutable("/usr/bin/systemctl") {
		return nil, ErrDaemon
	}
	psk, err := ensureHostPSK(dir)
	if err != nil {
		return nil, err
	}
	defer clear(psk)
	if err = writeIPsecFiles(dir, psk); err != nil {
		return nil, err
	}
	if err = publishHostPSK(filepath.Join(dir, "ipsec.psk")); err != nil {
		return nil, err
	}
	if err = exactFile(strokeSnippetPath, IPsecDaemonConfig()); err != nil {
		return nil, err
	}
	if err = fileContains(appArmorLocalPath, IPsecAppArmorAllow()); err != nil {
		return nil, err
	}
	_ = exec.Command("/usr/bin/systemctl", "stop", charonUnit).Run()
	if udpBound(500) || udpBound(4500) {
		return nil, ErrDaemon
	}
	cmd := exec.Command("/usr/bin/systemd-run",
		"--unit=apadana-charon",
		"--collect",
		"-p", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
		"-p", "NoNewPrivileges=yes",
		"-p", "Restart=on-failure",
		"-p", "WorkingDirectory="+dir,
		"-p", "Environment=PATH=/usr/lib/ipsec:/usr/sbin:/usr/bin:/sbin:/bin",
		starter, "--nofork", "--daemon", "charon", "--conf", filepath.Join(dir, "ipsec.conf"))
	cmd.Dir = dir
	if err = cmd.Run(); err != nil {
		return nil, ErrDaemon
	}
	running := &IPsec{}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if udpBound(500) && udpBound(4500) {
			return running, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	running.Stop()
	return nil, ErrDaemon
}

func (r *IPsec) Stop() {
	if r == nil {
		return
	}
	_ = exec.Command("/usr/bin/systemctl", "stop", charonUnit).Run()
}

func ensureHostPSK(dir string) ([]byte, error) {
	path := filepath.Join(dir, "ipsec.psk")
	body, err := os.ReadFile(path)
	if err == nil {
		if !HostPSKAccepted(body) {
			return nil, ErrInvalid
		}
		return body, nil
	}
	if !os.IsNotExist(err) {
		return nil, ErrDaemon
	}
	psk, err := newHostPSK(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err = writeExact(path, psk); err != nil {
		clear(psk)
		return nil, err
	}
	return psk, nil
}

func writeIPsecFiles(dir string, psk []byte) error {
	if !IPsecConfigAccepted(IPsecConfig()) {
		return ErrInvalid
	}
	secrets, err := IPsecSecrets(psk)
	if err != nil {
		return err
	}
	defer clear(secrets)
	if err = writeExact(filepath.Join(dir, "ipsec.conf"), IPsecConfig()); err != nil {
		return err
	}
	if err = writeExact(filepath.Join(dir, "ipsec.secrets"), secrets); err != nil {
		return err
	}
	if err = os.Chmod(filepath.Join(dir, "ipsec.secrets"), 0600); err != nil {
		return ErrDaemon
	}
	stale := filepath.Join(dir, "strongswan.conf")
	info, statErr := os.Lstat(stale)
	if os.IsNotExist(statErr) {
		return nil
	}
	if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ErrDaemon
	}
	if err = os.Remove(stale); err != nil {
		return ErrDaemon
	}
	return nil
}

func StoreHostPSK(dir, key string) error {
	if !exactProductDir(dir) || !HostPSKAccepted([]byte(key)) {
		return ErrInvalid
	}
	body := []byte(key)
	if err := writeExact(filepath.Join(dir, "ipsec.psk"), body); err != nil {
		return err
	}
	if err := writeIPsecFiles(dir, body); err != nil {
		return err
	}
	return publishHostPSK(filepath.Join(dir, "ipsec.psk"))
}

func ShareHostPSK(dir string) error {
	if !exactProductDir(dir) {
		return ErrInvalid
	}
	psk, err := ensureHostPSK(dir)
	if err != nil {
		return err
	}
	defer clear(psk)
	return publishHostPSK(filepath.Join(dir, "ipsec.psk"))
}

func publishHostPSK(path string) error {
	gid, err := apadanaGID()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	dirMode := os.FileMode(02750)
	fileMode := os.FileMode(0640)
	if ownGroup(dir, gid) != nil {
		dirMode = 0751
	}
	if ownGroup(path, gid) != nil {
		fileMode = 0644
	}
	if err = os.Chmod(dir, dirMode); err != nil {
		return ErrDaemon
	}
	return os.Chmod(path, fileMode)
}

func apadanaGID() (int, error) {
	body, err := os.ReadFile("/etc/group")
	if err != nil {
		return 0, ErrDaemon
	}
	for _, line := range bytes.Split(body, []byte{'\n'}) {
		fields := bytes.Split(line, []byte{':'})
		if len(fields) < 3 || string(fields[0]) != "apadana" {
			continue
		}
		gid, convErr := strconv.Atoi(string(fields[2]))
		if convErr != nil || gid < 0 {
			return 0, ErrDaemon
		}
		return gid, nil
	}
	return 0, ErrDaemon
}

func ownGroup(path string, gid int) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return ErrDaemon
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return ErrDaemon
	}
	if int(stat.Gid) == gid {
		return nil
	}
	if err = os.Chown(path, 0, gid); err != nil {
		return ErrDaemon
	}
	return nil
}

func exactFile(path string, body []byte) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ErrDaemon
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, body) {
		return ErrDaemon
	}
	return nil
}

func fileContains(path string, needle []byte) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ErrDaemon
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(stored, bytes.TrimRight(needle, "\n")) {
		return ErrDaemon
	}
	return nil
}

func regularExecutable(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 && info.Mode()&0111 != 0
}
