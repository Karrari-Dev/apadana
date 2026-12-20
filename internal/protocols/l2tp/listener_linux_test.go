//go:build linux

package l2tp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrepareProductRefusesOtherDirectories(t *testing.T) {
	if PrepareProduct(t.TempDir()) == nil || PrepareProduct("/etc/ppp") == nil || PrepareProduct("/var/lib/apadana/ocserv") == nil || PrepareProduct("/var/lib/apadana/openvpn") == nil {
		t.Fatal("another directory was prepared")
	}
	if ApplyLogins(t.TempDir(), nil) == nil {
		t.Fatal("a password file was written outside the product directory")
	}
}

func TestSyncProductConfigsRewritesStaleFiles(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "xl2tpd.conf")
	optPath := filepath.Join(dir, "options.xl2tpd")
	if err := os.WriteFile(confPath, []byte("[global]\nport = 1701\n[lns default]\nrequire chap = yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(optPath, []byte("require-mschap-v2\nauth\nmtu 1400\nmru 1400\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := syncProductConfigs(dir); err != nil {
		t.Fatal(err)
	}
	gotConf, err := os.ReadFile(confPath)
	if err != nil || !bytes.Equal(gotConf, ProductConfig()) {
		t.Fatal("stale xl2tpd.conf was not rewritten")
	}
	gotOpt, err := os.ReadFile(optPath)
	if err != nil || !bytes.Equal(gotOpt, ProductPPPOptions()) {
		t.Fatal("stale options.xl2tpd was not rewritten")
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

func TestWaitForUDPListenerSucceedsWithoutOtherPortChecks(t *testing.T) {
	done := make(chan struct{})
	checks := 0
	ok := waitForUDPListener(done, func() bool {
		checks++
		return checks >= 2
	}, time.Second)
	if !ok {
		t.Fatal("listener readiness did not succeed when udp port became bound")
	}
	close(done)
	if waitForUDPListener(done, func() bool { return false }, time.Second) {
		t.Fatal("exited daemon was treated as ready")
	}
}
