//go:build linux

package sslhost

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManualCertificateImportValidatesFilesBeforeWriting(t *testing.T) {
	working := t.TempDir()
	certPath, keyPath := filepath.Join(working, "host.crt"), filepath.Join(working, "host.key")
	writeFixture := func() {
		cert, key := issuedPair(t, "panel.example.org", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		if os.WriteFile(filepath.Join(working, "fullchain.pem"), cert, 0644) != nil || os.WriteFile(filepath.Join(working, "privkey.pem"), key, 0600) != nil {
			t.Fatal("cannot create certificate fixture")
		}
	}
	writeFixture()
	for old, dst := range map[string]string{"fullchain.pem": certPath, "privkey.pem": keyPath} {
		if err := os.Rename(filepath.Join(working, old), dst); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	req := ImportRequest{Surface: "panel", Hostname: "panel.example.org", CertificatePath: certPath, PrivateKeyPath: keyPath}
	quit := func() error { t.Fatal("invalid files got to the installer"); return nil }
	for _, tc := range []struct {
		set  func(*ImportRequest)
		code string
	}{
		{func(p *ImportRequest) { p.PrivateKeyPath = "host.key" }, "path"},
		{func(p *ImportRequest) { p.CertificatePath += ".missing" }, "certificate-file"},
		{func(p *ImportRequest) { p.PrivateKeyPath += ".missing" }, "private-key-file"},
		{func(p *ImportRequest) { p.Hostname = "other.example.org" }, "certificate-host"},
	} {
		in := req
		tc.set(&in)
		if got := ImportCode(importTo(root, in, quit)); got != tc.code {
			t.Fatalf("got %q; want %q", got, tc.code)
		}
	}
	writeFixture()
	in := req
	in.PrivateKeyPath = filepath.Join(working, "privkey.pem")
	if got := ImportCode(importTo(root, in, quit)); got != "certificate-pair" {
		t.Fatal(got)
	}
	for i := 0; i < 2; i++ {
		if err := importTo(root, req, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(Dir(root, req.Surface, 0, req.Hostname), "manual")
		if _, err := tls.LoadX509KeyPair(filepath.Join(dest, "fullchain.pem"), filepath.Join(dest, "privkey.pem")); err != nil {
			t.Fatal("managed pair not usable")
		}
		if info, err := os.Stat(filepath.Join(dest, "privkey.pem")); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("managed private key is not private")
		}
	}
}
