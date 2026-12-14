package panelapi

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

func TestListenOnAnAddressNotYetConfiguredFails(t *testing.T) {
	l, err := net.Listen("tcp", "192.0.2.77:0")
	if err == nil {
		l.Close()
		t.Skip("192.0.2.77 is configured on this host")
	}
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Fatalf("binding an address that is not up yet failed differently: %v", err)
	}
}

func TestListenOnAConfiguredAddressControl(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("control: loopback bind failed", err)
	}
	l.Close()
}
