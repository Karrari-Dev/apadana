package ocservservice

import (
	"net"
	"runtime"
	"testing"
)

func TestDirectoryStaysOutOfTheOtherServices(t *testing.T) {
	if Directory != "/var/lib/apadana/ocserv" {
		t.Fatal("the product directory moved")
	}
	if Owned("/etc/ocserv") || Owned("/etc/openvpn") || Owned("/var/lib/apadana/openvpn") || Owned("/etc/ocserv/private") || Owned("") {
		t.Fatal("another service directory was accepted")
	}
	if runtime.GOOS == "linux" && !Owned(Directory) {
		t.Fatal("the product directory was not accepted")
	}
	listen := Listen()
	address := net.ParseIP(listen.Address)
	if address == nil || !address.IsUnspecified() || address.IsLoopback() || listen.Port != 41143 || listen.Device != "apocs0" || listen.Network != "10.72.0.0" || listen.Mask != "255.255.0.0" {
		t.Fatal("the product listener moved")
	}
	if listen.Port == 443 || listen.Port == 8443 || listen.Port == 41194 || listen.Port == 51820 {
		t.Fatal("the product listener uses another service port")
	}
	if Attached() != nil {
		t.Fatal("a service was attached without a process")
	}
}
