//go:build linux

package install

import (
	"bytes"
	"os"

	"apadana.local/apadana/internal/protocols/l2tp"
)

func installProtocolHostFiles(gid uint32) error {
	for _, dir := range []string{"/var/lib/apadana/openvpn", "/var/lib/apadana/ocserv", "/var/lib/apadana/l2tp"} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	if gid != 0 {
		if err := os.Chown("/var/lib/apadana/l2tp", 0, int(gid)); err != nil {
			return err
		}
		if err := os.Chmod("/var/lib/apadana/l2tp", 02750); err != nil {
			return err
		}
	}
	if err := os.MkdirAll("/etc/strongswan.d/charon", 0755); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/strongswan.d/charon/zz-apadana.conf", l2tp.IPsecDaemonConfig(), 0644); err != nil {
		return err
	}
	if err := os.MkdirAll("/etc/apparmor.d/local", 0755); err != nil {
		return err
	}
	path := "/etc/apparmor.d/local/usr.lib.ipsec.charon"
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	needle := bytes.TrimRight(l2tp.IPsecAppArmorAllow(), "\n")
	if bytes.Contains(body, needle) {
		return nil
	}
	if len(body) > 0 && !bytes.HasSuffix(body, []byte("\n")) {
		body = append(body, '\n')
	}
	body = append(body, l2tp.IPsecAppArmorAllow()...)
	return os.WriteFile(path, body, 0644)
}
