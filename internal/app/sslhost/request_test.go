package sslhost

import "testing"

func TestCertificateRequestLine(t *testing.T) {
	line := Request{Surface: "panel", Hostname: "panel.example.com", Email: "admin@example.com"}.Line()
	got, err := Parse(line)
	if err != nil || got.Renew || got.Surface != "panel" || got.Hostname != "panel.example.com" || got.Email != "admin@example.com" {
		t.Fatal("request", got, err)
	}
	if _, err = Parse("issue panel 0 203.0.113.10 admin@example.com"); err == nil {
		t.Fatal("ip accepted")
	}
	if _, err = Parse("issue panel 0 panel.example.com:443 admin@example.com"); err == nil {
		t.Fatal("port accepted")
	}
	if PublicError("connection refused on port 80") != "port 80 must be reachable from the internet for automatic certificates" {
		t.Fatal("port 80 message")
	}
	if PublicError("NXDOMAIN") != "DNS does not point this domain at this server yet" {
		t.Fatal("dns message")
	}
}
