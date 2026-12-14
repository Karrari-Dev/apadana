//go:build linux

package ocserv

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPrepareProductRefusesOtherDirectories(t *testing.T) {
	if PrepareProduct(t.TempDir()) == nil || PrepareProduct("/var/lib/apadana/openvpn") == nil || PrepareProduct("/etc/ocserv") == nil || PrepareProduct("/var/lib/apadana/ocserv/nested") == nil {
		t.Fatal("another directory was prepared")
	}
}

func TestPrepareInstalledAnyConnectDirectory(t *testing.T) {
	if os.Getenv("APADANA_OCSERV_PREPARE") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("the product directory needs root")
	}
	dir := "/var/lib/apadana/ocserv"
	if !exactProductDir(dir) {
		t.Fatal("the product directory was rejected")
	}
	info, err := os.Lstat(dir)
	if err == nil {
		entries, readErr := os.ReadDir(dir)
		if readErr != nil || info.Mode()&os.ModeSymlink != 0 || len(entries) != 0 {
			t.Fatal("the product directory is already present")
		}
	} else if !os.IsNotExist(err) {
		t.Fatal("the product directory was not readable")
	}
	if listenerBound(41143) {
		t.Fatal("the product port is already open")
	}
	if _, err = os.Stat("/sys/class/net/apocs0"); err == nil {
		t.Fatal("the product device is already present")
	}
	passwords := "/var/lib/apadana/openvpn/passwords"
	beforePasswords := fileSize(passwords)
	enabled, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
	if !strings.Contains(string(enabled), "masked") {
		t.Fatal("the distro ocserv unit is not masked")
	}
	prepared := false
	t.Cleanup(func() {
		if prepared {
			return
		}
		_ = os.RemoveAll(dir)
	})
	if err = PrepareProduct(dir); err != nil {
		t.Fatal("the product directory was not prepared")
	}
	port, err := ProductPort(dir)
	passwd, statErr := os.Stat(dir + "/passwd")
	conf, confErr := os.ReadFile(dir + "/ocserv.conf")
	cert := certificateLifetime(t, dir+"/server.crt")
	if err != nil || port != 41143 || statErr != nil || passwd.Size() != 0 || confErr != nil || !strings.Contains(string(conf), "listen-host = 0.0.0.0\n") || !strings.Contains(string(conf), "tcp-port = 41143\n") || !strings.Contains(string(conf), "udp-port = 41143\n") || !strings.Contains(string(conf), "device = apocs0\n") || strings.Contains(string(conf), "tcp-port = 443\n") {
		t.Fatal("the product directory was not exact")
	}
	if cert.Subject.CommonName != "127.0.0.1" || cert.NotAfter.Before(time.Now().Add(800*24*time.Hour)) {
		t.Fatal("the product certificate was not exact")
	}
	if listenerBound(41143) {
		t.Fatal("preparing the directory opened the port")
	}
	if _, err = os.Stat("/sys/class/net/apocs0"); err == nil {
		t.Fatal("preparing the directory created the device")
	}
	if fileSize(passwords) != beforePasswords {
		t.Fatal("the product directory changed the OpenVPN password file")
	}
	again, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
	if !strings.Contains(string(again), "masked") {
		t.Fatal("the distro ocserv unit changed")
	}
	prepared = true
}

func listenerBound(port int) bool {
	needle := ":" + upperHex(port)
	for _, path := range []string{"/proc/net/tcp", "/proc/net/udp"} {
		body, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.ToUpper(string(body)), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 3 && strings.HasSuffix(fields[1], needle) && (fields[3] == "0A" || fields[3] == "07") && (strings.HasPrefix(fields[1], "00000000:") || strings.HasPrefix(fields[1], "0100007F:")) {
				return true
			}
		}
	}
	return false
}

func certificateLifetime(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(path)
	block, _ := pem.Decode(raw)
	if err != nil || block == nil {
		t.Fatal("the product certificate was not readable")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal("the product certificate was not readable")
	}
	return cert
}
