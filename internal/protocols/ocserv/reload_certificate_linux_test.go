//go:build linux

package ocserv

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestReloadPublishesTheReplacementCertificate(t *testing.T) {
	if os.Getenv("APADANA_OCSERV_RELOAD_TEST") != "1" {
		t.Skip("requires ocserv and ocpasswd on a Linux test host")
	}
	dir := filepath.Join(t.TempDir(), "server")
	port := freePort(t)
	settings := Settings{Address: "127.0.0.1", Port: port, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}
	if err := WriteService(dir, "test-reload", bytes.Repeat([]byte("A"), passwordLength), settings); err != nil {
		t.Fatal(err)
	}
	running, err := Start(dir, port)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Stop()

	const publicHost = "192.0.2.10"
	if err := writeCertificateFor(dir, time.Hour, []string{publicHost}); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "server.crt")
	earlier := time.Now().Add(-time.Minute)
	for _, path := range []string{certPath, filepath.Join(dir, "server.key")} {
		if err := os.Chtimes(path, earlier, earlier); err != nil {
			t.Fatal(err)
		}
	}
	if err := running.ReloadIfStale(); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("cannot read the replacement certificate")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{
		RootCAs: roots, ServerName: publicHost, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("the running listener did not serve the replacement certificate: %v", err)
	}
	conn.Close()
}
