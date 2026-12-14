package ocserv

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoopbackPortRejectsAPublicListener(t *testing.T) {
	dir := t.TempDir()
	body := []byte("listen-host = 127.0.0.1\ndevice = ocstmp0\nipv4-network = 10.77.41.0\ntcp-port = 11948\n")
	if err := os.WriteFile(filepath.Join(dir, "ocserv.conf"), body, 0600); err != nil {
		t.Fatal("fixture")
	}
	port, err := LoopbackPort(dir)
	if err != nil || port != 11948 {
		t.Fatal("the loopback listener was rejected")
	}
	public := []byte("listen-host = 0.0.0.0\ndevice = ocstmp0\nipv4-network = 10.77.41.0\ntcp-port = 11948\n")
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), public, 0600); err != nil {
		t.Fatal("fixture")
	}
	if _, err = LoopbackPort(dir); err == nil {
		t.Fatal("a public listener was accepted")
	}
	if _, err = LoopbackPort("/var/lib/apadana/openvpn"); err == nil {
		t.Fatal("the openvpn directory was accepted")
	}
	if _, err = LoopbackPort("/etc/ocserv"); err == nil {
		t.Fatal("the distro directory was accepted")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if _, err = LoopbackPort("/var/lib/apadana/ocserv"); !os.IsNotExist(err) && err != ErrInvalid {
		t.Fatal("the missing product directory was treated as ready")
	}
}

func TestProductPortRejectsLoopback(t *testing.T) {
	dir := t.TempDir()
	want := ProductSettings()
	body := []byte("listen-host = 0.0.0.0\ndevice = apocs0\nipv4-network = 10.72.0.0\nipv4-netmask = 255.255.0.0\ntcp-port = 41143\nudp-port = 41143\n")
	if err := os.WriteFile(filepath.Join(dir, "ocserv.conf"), body, 0600); err != nil {
		t.Fatal("fixture")
	}
	port, err := ProductPort(dir)
	if err != nil || port != want.Port || want.Port == 443 || want.Port == 8443 || want.Port == 41194 || want.Port == 51820 {
		t.Fatal("the product listener was rejected")
	}
	if _, err = LoopbackPort(dir); err == nil {
		t.Fatal("the product listener was treated as loopback")
	}
	loop := []byte("listen-host = 127.0.0.1\ndevice = ocstmp0\nipv4-network = 10.77.41.0\nipv4-netmask = 255.255.255.0\ntcp-port = 11948\nudp-port = 11949\n")
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), loop, 0600); err != nil {
		t.Fatal("fixture")
	}
	if _, err = ProductPort(dir); err == nil {
		t.Fatal("a loopback listener was treated as the product listener")
	}
	wrong := []byte("listen-host = 0.0.0.0\ndevice = ocstmp0\nipv4-network = 10.77.41.0\nipv4-netmask = 255.255.255.0\ntcp-port = 41143\nudp-port = 41143\n")
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), wrong, 0600); err != nil {
		t.Fatal("fixture")
	}
	if _, err = ProductPort(dir); err == nil {
		t.Fatal("a temporary device was accepted on the public listener")
	}
	moved := []byte("listen-host = 0.0.0.0\ndevice = apocs0\nipv4-network = 10.72.0.0\nipv4-netmask = 255.255.0.0\ntcp-port = 4443\nudp-port = 4444\n")
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), moved, 0600); err != nil {
		t.Fatal("fixture")
	}
	port, err = ProductPort(dir)
	if err != nil || port != 4443 {
		t.Fatal("the saved product port was rejected")
	}
	closed := []byte("listen-host = 0.0.0.0\ndevice = apocs0\nipv4-network = 10.72.0.0\nipv4-netmask = 255.255.0.0\ntcp-port = 443\nudp-port = 443\n")
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), closed, 0600); err != nil {
		t.Fatal("fixture")
	}
	if _, err = ProductPort(dir); err == nil {
		t.Fatal("port 443 was accepted")
	}
}

func TestInstalledConfigKeepsTheSavedPort(t *testing.T) {
	current := []byte("tcp-port = 4443\nudp-port = 4444\n")
	tcp, udp := installedPorts(current)
	body := installedConfig("/var/lib/apadana/ocserv", tcp, udp)
	if tcp != 4443 || udp != 4444 || !strings.Contains(body, "tcp-port = 4443\n") || !strings.Contains(body, "udp-port = 4444\n") || !strings.Contains(body, "device = apocs0\n") || !strings.Contains(body, "route = default\n") || strings.Contains(body, "tcp-port = 443\n") {
		t.Fatal("the saved cisco ports were replaced")
	}
	blocked := installedConfig("/var/lib/apadana/ocserv", 443, 80)
	if !strings.Contains(blocked, "tcp-port = 41143\n") || !strings.Contains(blocked, "udp-port = 41143\n") {
		t.Fatal("a closed port was kept")
	}
}
