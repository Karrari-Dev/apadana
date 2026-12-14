package sslhost

import (
	"net"
	"testing"
)

func TestFailedRenewalKeepsTheWorkingCertificateActive(t *testing.T) {
	if hold, err := net.Listen("tcp", "0.0.0.0:80"); err == nil {
		defer hold.Close()
	}
	root := t.TempDir()
	req := Request{Renew: true, Surface: "panel", Hostname: "panel.example.com"}
	dir := Dir(root, req.Surface, req.ResellerID, req.Hostname)
	if err := Write(dir, "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n"); err != nil {
		t.Fatal(err)
	}
	if err := WriteStatus(dir, "active", ""); err != nil {
		t.Fatal(err)
	}
	if err := runIn(root, req); err == nil {
		t.Fatal("renewal unexpectedly succeeded")
	}
	if status, detail, ok := ReadStatus(dir); !ok || status != "active" {
		t.Fatalf("a failed renewal turned the working certificate into %q (%s)", status, detail)
	}
	fresh := Request{Surface: "panel", Hostname: "new.example.com"}
	if err := runIn(root, fresh); err == nil {
		t.Fatal("issue unexpectedly succeeded")
	}
	if status, _, ok := ReadStatus(Dir(root, fresh.Surface, 0, fresh.Hostname)); !ok || status != "error" {
		t.Fatalf("a failed first issue must still report an error, got %q", status)
	}
}
