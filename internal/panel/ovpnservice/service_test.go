package ovpnservice

import (
	"net"
	"runtime"
	"testing"
)

func TestOwnedRejectsTheDistroDirectory(t *testing.T) {
	if Directory != "/var/lib/apadana/openvpn" {
		t.Fatal("the product directory moved")
	}
	if Owned("/etc/openvpn") || Owned("/etc/openvpn/server") || Owned("openvpn") || Owned("") {
		t.Fatal("a distro OpenVPN directory was accepted")
	}
	if runtime.GOOS == "linux" && !Owned(Directory) {
		t.Fatal("the product directory was rejected")
	}
	if Attached() != nil {
		t.Fatal("a service was attached without a process")
	}
	listen := Listen()
	address := net.ParseIP(listen.Address)
	if address == nil || address.IsLoopback() || !address.IsUnspecified() || listen.Port != 41194 || listen.Device != "apovpn0" || listen.Network != "10.71.0.0" || listen.Mask != "255.255.0.0" {
		t.Fatal("the product listener is not a real port")
	}
}
