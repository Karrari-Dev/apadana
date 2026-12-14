//go:build linux

package panelapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func secureFixtureDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe")
	if os.WriteFile(probe, []byte("fixture"), 0600) != nil {
		t.Fatal("cannot create owned private file fixture")
	}
	if b, err := privateFile(probe, 64); err != nil {
		t.Skip("NOT_RUN: private loader positive fixture requires safe root/current-EUID TMPDIR ancestors, excluding sticky /tmp")
	} else {
		clear(b)
	}
	return dir
}
func TestPanelPrivateFileSafety(t *testing.T) {
	for _, name := range []string{"valid", "mode", "symlink", "ancestor-symlink", "ancestor-writable", "hardlink", "directory", "empty", "oversize", "relative", "changed-owner"} {
		t.Run(name, func(t *testing.T) {
			dir := secureFixtureDirectory(t)
			file := filepath.Join(dir, "input")
			if err := os.WriteFile(file, []byte("private synthetic fixture"), 0600); err != nil {
				t.Fatal("cannot create owned leaf fixture")
			}
			want := false
			switch name {
			case "valid":
				want = true
			case "mode":
				if os.Chmod(file, 0644) != nil {
					t.Fatal("cannot set owned mode fixture")
				}
			case "symlink":
				link := filepath.Join(dir, "alias")
				if os.Symlink(file, link) != nil {
					t.Fatal("cannot create owned symlink")
				}
				file = link
			case "ancestor-symlink":
				link := filepath.Join(dir, "alias")
				if os.Symlink(dir, link) != nil {
					t.Fatal("cannot create ancestor symlink")
				}
				file = filepath.Join(link, "input")
			case "ancestor-writable":
				if os.Chmod(dir, 0777) != nil {
					t.Fatal("cannot create writable ancestor")
				}
				defer os.Chmod(dir, 0700)
			case "hardlink":
				if os.Link(file, filepath.Join(dir, "linked")) != nil {
					t.Fatal("cannot create owned hardlink")
				}
			case "directory":
				file = dir
			case "empty":
				if os.WriteFile(file, nil, 0600) != nil {
					t.Fatal("cannot empty owned fixture")
				}
			case "oversize":
				if os.WriteFile(file, bytes.Repeat([]byte{1}, 65), 0600) != nil {
					t.Fatal("cannot size owned fixture")
				}
			case "relative":
				file = "input"
			case "changed-owner":
				if os.Geteuid() != 0 {
					t.Skip("NOT_RUN: changing a test leaf owner requires root fixture")
				}
				if os.Chown(file, 1, 1) != nil {
					t.Fatal("cannot create foreign-owned leaf")
				}
			}
			b, err := privateFile(file, 64)
			defer clear(b)
			if want {
				if err != nil || string(b) != "private synthetic fixture" {
					t.Fatal("valid private file failed")
				}
			} else if err != ErrConfig || len(b) != 0 {
				t.Fatal("unsafe private file returned bytes")
			}
		})
	}
}
func TestPanelPublicLoaderRequiresNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		if _, err := Load("/file-must-not-be-read"); err != ErrDenied {
			t.Fatal("root API role reached a file read")
		}
		return
	}
	dir := secureFixtureDirectory(t)
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, configBytes(t, configFixture()), 0600); err != nil {
		t.Fatal("cannot create owned config fixture")
	}
	if c, err := Load(file); err != nil || c.NodeID != testNode {
		t.Fatal("non-root secure config load rejected")
	}
}

func TestPanelTLSLoadsOnlyMatchingCurrentPrivatePair(t *testing.T) {
	for _, name := range []string{"valid", "wrong-host", "wrong-key", "expired"} {
		t.Run(name, func(t *testing.T) {
			dir := secureFixtureDirectory(t)
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal("cannot generate synthetic TLS fixture")
			}
			defer clear(key)
			until := time.Now().Add(time.Hour)
			if name == "expired" {
				until = time.Now().Add(-time.Minute)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic API fixture"}, DNSNames: []string{"api.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			cert, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
			if err != nil {
				t.Fatal("cannot create synthetic TLS certificate")
			}
			if name == "wrong-key" {
				_, different, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal("cannot generate different synthetic TLS key")
				}
				copy(key, different)
				clear(different)
			}
			pk, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal("cannot encode synthetic TLS key")
			}
			defer clear(pk)
			certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			if os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600) != nil || os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600) != nil {
				t.Fatal("cannot write owned synthetic TLS inputs")
			}
			origin := "https://api.example.test"
			if name == "wrong-host" {
				origin = "https://foreign.example.test"
			}
			out, err := loadTLS(Config{TLSCertificateFile: certFile, TLSPrivateKeyFile: keyFile, Origin: origin})
			if name == "valid" {
				if err != nil || out == nil || len(out.Certificates) != 1 {
					t.Fatal("valid private TLS pair rejected")
				}
			} else if out != nil || err != ErrConfig {
				t.Fatal("invalid private TLS pair accepted")
			}
		})
	}
}
