package panelsettings

import (
	"apadana.local/apadana/internal/app/sslhost"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSLAcceptsAMatchingCertificateAndRefusesPort443(t *testing.T) {
	store := NewMemory(8443)
	store.SetSSLRoot(t.TempDir())
	if _, err := store.IssueSSL(SSLIssue{Hostname: "203.0.113.10", Surface: "panel", Mode: "auto"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("ip accepted")
	}
	email := "admin@example.com"
	if _, err := store.IssueSSL(SSLIssue{Hostname: "panel.example.com", Surface: "panel", Mode: "auto", Email: &email}); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "443") || !strings.Contains(err.Error(), "helper") {
		t.Fatal("auto opened")
	}
	view := store.SSL()
	rows := view["bindings"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["status"] != "error" || view["acme_email"] != email || view["host_available"] != false {
		t.Fatal("auto row")
	}
	certPEM, keyPEM := testCertificate(t, "panel.example.com")
	store.SetCertificateImporter(func(line string) error {
		req, err := sslhost.ParseImport(line)
		if err != nil {
			return err
		}
		dir := filepath.Join(sslhost.Dir(store.sslRoot, req.Surface, req.ResellerID, req.Hostname), "manual")
		return sslhost.Write(dir, certPEM, keyPEM)
	})
	saved, err := store.IssueSSL(SSLIssue{Hostname: "https://panel.example.com", Surface: "panel", Mode: "manual", CertificatePath: "/root/cert.crt", PrivateKeyPath: "/root/private.key"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(saved)
	row := saved["bindings"].([]any)[0].(map[string]any)
	if err != nil || row["status"] != "active" || row["locked"] != true || row["public_url"] != "https://panel.example.com:8443" || strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), keyPEM) {
		t.Fatal("manual")
	}
	if store.Access("203.0.113.10:8443") != "deny" || store.Access("panel.example.com:8443") != "panel-tls" || !store.PanelLocked() {
		t.Fatal("domain lock")
	}
	if _, link := store.PublicLink("abc"); !strings.Contains(link, "http://server:2099/") {
		t.Fatal("dedicated subscription must not borrow the panel certificate", link)
	}
	store.values.UIPort = 9443
	again := store.SSL()["bindings"].([]any)[0].(map[string]any)
	if again["public_url"] != "https://panel.example.com:9443" || store.Access("panel.example.com:9443") != "panel-tls" {
		t.Fatal("port change")
	}
	if _, link := store.PublicLink("abc"); !strings.HasPrefix(link, "http://") {
		t.Fatal("subscription stayed with the panel certificate")
	}
	if _, err = store.IssueSSL(SSLIssue{Hostname: "panel.example.com", Surface: "subscription", Mode: "manual", CertificatePath: "/root/cert.crt", PrivateKeyPath: "/root/private.key"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("domain moved")
	}
	if _, err = store.DisableSSL(1); err != nil || len(store.SSL()["bindings"].([]any)) != 0 || store.Access("203.0.113.10:9443") != "" || store.PanelLocked() {
		t.Fatal("disable")
	}
}

func testCertificate(t *testing.T, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestFailedAutoSSLPreservesHTTPAndDoesNotNotify(t *testing.T) {
	store := NewMemory(8443)
	store.SetSSLRoot(t.TempDir())
	store.SetCertificateIssuer(func(string) error { return nil })
	notifications := 0
	store.SetSSLChanged(func() { notifications++ })
	host := "bad.example.com"
	if _, err := store.IssueSSL(SSLIssue{Hostname: host, Surface: "panel", Mode: "auto"}); err != nil {
		t.Fatal(err)
	}
	if err := sslhost.WriteStatus(store.materialDir(store.rows()[0]), "error", "NXDOMAIN"); err != nil {
		t.Fatal(err)
	}
	store.SettleSSL()
	if store.rows()[0].Status != "error" || notifications != 0 || store.PanelLocked() || store.Access("192.0.2.1:8443") != "" {
		t.Fatal("automatic failure changed the active transport")
	}
}

func TestAutoSSLExplainsScopedProgressAndNeverShowsHelperDetails(t *testing.T) {
	store := NewMemory(8443)
	store.SetSSLRoot(t.TempDir())
	store.SetCertificateIssuer(func(string) error { return nil })
	for i, scope := range []struct {
		surface  string
		reseller int64
	}{{"panel", 0}, {"subscription", 0}, {"panel", 3}, {"subscription", 3}} {
		host := "test" + string(rune('a'+i)) + ".example.test"
		if _, err := store.IssueSSL(SSLIssue{Hostname: host, Surface: scope.surface, Mode: "auto", ResellerID: scope.reseller}); err != nil {
			t.Fatal("could not queue fixture")
		}
		get := func() map[string]any {
			return store.SSL()["bindings"].([]any)[i].(map[string]any)
		}
		if get()["issue_stage"] != "queued" {
			t.Fatal("new submission is not queued")
		}
		path := store.materialDir(store.rows()[i])
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		state := filepath.Join(path, "status.txt")
		if err := os.WriteFile(state, []byte("pending\n\ndns\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if row := get(); row["issue_stage"] != "dns" || row["status"] != "pending" {
			t.Fatal("working stage not visible")
		}
		if err := os.WriteFile(state, []byte("error\nNXDOMAIN private-runtime-string\ndns\n"), 0600); err != nil {
			t.Fatal(err)
		}
		store.SettleSSL()
		row := get()
		if row["issue_stage"] != "dns" || row["issue_error"] != "dns_lookup" || row["status"] != "error" {
			t.Fatal("actionable DNS stage not visible")
		}
		raw, _ := json.Marshal(row)
		if strings.Contains(string(raw), "private-runtime-string") {
			t.Fatal("untrusted detail exposed")
		}
	}
}
