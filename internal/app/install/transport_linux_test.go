//go:build linux

package install

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func syntheticInstallCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic key generation failed")
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic installation only"}, DNSNames: []string{"panel.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal("synthetic certificate generation failed")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("synthetic key encoding failed")
	}
	defer clear(keyDER)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestInstallRootPanelTransportActualInputCollection(t *testing.T) {
	for _, name := range []string{"http-one", "https-three", "https-host-mismatch"} {
		t.Run(name, func(t *testing.T) {
			dir := installFileFixture(t)
			r, template, material := renderFixture(t)
			defer material.clear()
			cert, key := syntheticInstallCertificate(t)
			defer clear(key)
			if strings.HasPrefix(name, "http-") {
				r = httpInstallRequest()
			}
			r.ReleaseProofFile = filepath.Join(dir, "release.json")
			want := 1
			if panelHTTPS(r) {
				r.TLSCertificateFile, r.TLSPrivateKeyFile, want = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), 3
			}
			if name == "https-host-mismatch" {
				r.Origin = "https://other.example.test:8443"
			}
			data := map[string][]byte{r.ReleaseProofFile: mustJSON(template.release)}
			if panelHTTPS(r) {
				data[r.TLSCertificateFile], data[r.TLSPrivateKeyFile] = cert, key
			}
			for path, body := range data {
				if os.WriteFile(path, body, 0600) != nil {
					t.Fatal("private fixture creation failed")
				}
				defer clear(body)
			}
			got, err := collectInputs(r)
			defer got.clear()
			if name == "https-host-mismatch" {
				if err == nil {
					t.Fatal("HTTPS hostname mismatch accepted")
				}
				return
			}
			if err != nil || len(got.files) != want || got.release != template.release {
				t.Fatal("actual optional TLS input inventory incorrect")
			}
			for _, f := range got.files {
				if f.path == "" || f.hash != sha256.Sum256(f.data) {
					t.Fatal("absent or unbound input slot accepted")
				}
			}
			if got.files[inputBaseCount(r)-1].path != r.ReleaseProofFile {
				t.Fatal("release input slot changed unexpectedly")
			}
			if !panelHTTPS(r) {
				for _, f := range got.files {
					if f.path == filepath.Join(dir, "cert.pem") || f.path == filepath.Join(dir, "key.pem") {
						t.Fatal("HTTP read synthetic TLS input")
					}
				}
			}
		})
	}
}

func TestInstallPanelReadinessTransportContract(t *testing.T) {
	for _, name := range []string{"http", "https", "https-untrusted", "https-host-mismatch", "http-redirect", "http-setup-required", "http-unknown-body", "http-oversize"} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				requests.Add(1)
				if req.URL.Path != "/api/v1/auth/status" || req.Method != http.MethodGet {
					t.Error("unexpected readiness request")
				}
				switch name {
				case "http-redirect":
					w.Header().Set("Location", "http://foreign.invalid/")
					w.WriteHeader(http.StatusFound)
				case "http-setup-required":
					_, _ = io.WriteString(w, `{"setup_required":false}`)
				case "http-unknown-body":
					_, _ = io.WriteString(w, `{"setup_required":false,"unexpected":1}`)
				case "http-oversize":
					_, _ = io.WriteString(w, strings.Repeat(" ", 4097)+`{"setup_required":false}`)
				default:
					_, _ = io.WriteString(w, `{"setup_required":true}`)
				}
			})
			server := httptest.NewUnstartedServer(handler)
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			https := strings.HasPrefix(name, "https")
			if https {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			r, in := httpInstallRequest(), inputs{files: make([]inputFile, 1)}
			r.ListenAddress = netip.MustParseAddrPort(server.Listener.Addr().String())
			if https {
				r = syntheticRequest()
				r.ListenAddress = netip.MustParseAddrPort(server.Listener.Addr().String())
				r.Origin = "https://127.0.0.1:8443"
				in.files = make([]inputFile, 3)
				in.files[0].data = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
				if name == "https-untrusted" {
					other, key := syntheticInstallCertificate(t)
					defer clear(key)
					in.files[0].data = other
				}
				if name == "https-host-mismatch" {
					r.Origin = "https://different.example.test:8443"
				}
			}
			client, tr, err := readinessClient(r, in)
			if err != nil {
				t.Fatal("valid transport configuration rejected")
			}
			defer tr.CloseIdleConnections()
			if tr.Proxy != nil || (tr.TLSClientConfig != nil) != https || client.Timeout != 2*time.Second {
				t.Fatal("transport selected from an untrusted source")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
			defer cancel()
			err = waitAPIReadiness(ctx, r, in)
			want := name == "http" || name == "https"
			if (err == nil) != want {
				t.Fatal("readiness accepted wrong transport, TLS trust or response")
			}
			if !strings.HasPrefix(name, "https-") && requests.Load() == 0 {
				t.Fatal("no actual HTTP readiness request observed")
			}
		})
	}
}

func TestInstallPanelReadinessRejectsInvalidInventory(t *testing.T) {
	for _, name := range []string{"http-tls-slots", "https-no-tls-slots", "http-extra-input", "invalid-origin"} {
		t.Run(name, func(t *testing.T) {
			r, in := httpInstallRequest(), inputs{files: make([]inputFile, 1)}
			switch name {
			case "http-tls-slots":
				in.files = make([]inputFile, 3)
			case "https-no-tls-slots":
				r = syntheticRequest()
			case "http-extra-input":
				in.files = append(in.files, inputFile{})
			case "invalid-origin":
				r.Origin = ""
			}
			if c, tr, err := readinessClient(r, in); err == nil || c != nil || tr != nil {
				t.Fatal("invalid inventory reached readiness dialer")
			}
		})
	}
}
