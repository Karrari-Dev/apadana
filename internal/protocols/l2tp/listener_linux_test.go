//go:build linux

package l2tp

import (
	"os"
	"testing"
)

func TestPrepareProductRefusesOtherDirectories(t *testing.T) {
	if PrepareProduct(t.TempDir()) == nil || PrepareProduct("/etc/ppp") == nil || PrepareProduct("/var/lib/apadana/ocserv") == nil || PrepareProduct("/var/lib/apadana/openvpn") == nil {
		t.Fatal("another directory was prepared")
	}
	if ApplyLogins(t.TempDir(), nil) == nil {
		t.Fatal("a password file was written outside the product directory")
	}
}

func TestPrepareInstalledL2TPDirectory(t *testing.T) {
	if os.Getenv("APADANA_L2TP_PREPARE") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("the product directory needs root")
	}
	dir := ProductDirectory
	before443 := tcpBound(443)
	before500 := udpBound(500)
	before4500 := udpBound(4500)
	before1701 := udpBound(ListenPort)
	beforeTCP := tcpBound(ListenPort)
	if err := PrepareProduct(dir); err != nil {
		t.Fatal("the product directory was not prepared")
	}
	if !Ready(dir) {
		t.Fatal("the product directory was not exact")
	}
	if udpBound(ListenPort) != before1701 || tcpBound(443) != before443 || udpBound(500) != before500 || udpBound(4500) != before4500 || tcpBound(ListenPort) != beforeTCP {
		t.Fatal("preparing the directory opened a port")
	}
}
