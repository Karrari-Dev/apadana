//go:build linux

package ocserv

import (
	"net"
	"testing"
	"time"
)

func TestProductCertificateKeepsLoopbackAndNamesTheClientHost(t *testing.T) {
	dir := t.TempDir()
	if err := writeCertificateFor(dir, time.Hour, []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	cert := certificateLifetime(t, dir+"/server.crt")
	if cert.Subject.CommonName != "127.0.0.1" {
		t.Fatal("common name changed")
	}
	loopback, host := false, false
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			loopback = true
		}
		if ip.Equal(net.ParseIP("192.0.2.1")) {
			host = true
		}
	}
	if !loopback || !host {
		t.Fatal("the certificate names were not kept")
	}
	if err := writeCertificateFor(dir, time.Hour, []string{"bad host"}); err == nil {
		t.Fatal("an unsafe name was written")
	}
}
