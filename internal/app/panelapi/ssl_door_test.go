package panelapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/panel/httpapi"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/platform/password"
)

func TestFailedAutomaticSSLKeepsHTTPOnTheSameListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	origin := "http://" + ln.Addr().String()
	root := t.TempDir()
	store := panelsettings.NewMemory(port)
	store.SetSSLRoot(root)
	store.SetCertificateIssuer(func(string) error { return nil })
	store.SetSSLChanged(func() { t.Error("failed issuance notified a listener change") })
	handler := guardConfiguredTransport(origin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/status" {
			t.Error("unexpected route")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server := &http.Server{Handler: handler}
	go func() {
		_ = server.Serve(liveTransport(ln, nil, func() (*tls.Config, bool) { return sharedPanelTransport(store) }))
	}()
	defer server.Close()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	status := func() {
		t.Helper()
		res, err := client.Get(origin + "/api/v1/auth/status")
		if err != nil {
			t.Fatal("HTTP login route unreachable", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Fatal(res.StatusCode)
		}
	}
	status()
	const host = "failed.example.test"
	if _, err := store.IssueSSL(panelsettings.SSLIssue{Hostname: host, Surface: "panel", Mode: "auto"}); err != nil {
		t.Fatal(err)
	}
	status()
	if err := sslhost.WriteStatus(sslhost.Dir(root, "panel", 0, host), "error", "NXDOMAIN"); err != nil {
		t.Fatal(err)
	}
	store.SettleSSL()
	status()
	binding := store.SSL()["bindings"].([]any)[0].(map[string]any)
	if binding["status"] != "error" {
		t.Fatal("failed issuance not visible")
	}
}

func TestOptionalTLSDoesNotInterruptHTTPOnTheSharedListener(t *testing.T) {
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	defer certSource.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := func() (*tls.Config, bool) { return certSource.TLS.Clone(), true }
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			w.WriteHeader(http.StatusAccepted)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	})}
	go func() { _ = server.Serve(liveTransport(ln, nil, config)) }()
	defer server.Close()
	dialer := net.Dialer{Timeout: time.Second}
	slow, err := dialer.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	for _, tc := range []struct {
		scheme   string
		expected int
	}{{"http", 204}, {"https", 202}, {"http", 204}} {
		c := certSource.Client()
		c.Timeout = time.Second
		res, err := c.Get(tc.scheme + "://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.expected {
			t.Fatalf("%s: %d", strings.ToUpper(tc.scheme), res.StatusCode)
		}
	}
}

func TestSSLTransitionsKeepActualPanelLoginReachable(t *testing.T) {
	pool, ctx, _ := centralSinkDatabase(t)
	storeIDs, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	const fixturePass = "SyntheticPass127"
	hash, err := password.Hash(ctx, []byte(fixturePass))
	if err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256([]byte("test-only transport bootstrap"))
	if _, err := storeIDs.Setup(ctx, "FixtureAdmin", hash, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	origin := "http://" + ln.Addr().String()
	store := panelsettings.NewMemory(port)
	root := t.TempDir()
	store.SetSSLRoot(root)
	const hostname = "fixture.example.test"
	pair, trust := sslFixture(t, hostname)
	store.SetCertificateImporter(func(line string) error {
		req, err := sslhost.ParseImport(line)
		if err != nil {
			return err
		}
		return sslhost.Write(filepath.Join(sslhost.Dir(root, req.Surface, req.ResellerID, req.Hostname), "manual"), pair[0], pair[1])
	})
	store.SetCertificateIssuer(func(string) error { return nil })
	httpapi.SetExtraLoginOrigin(panelLoginOrigin(origin, store.Access, nil))
	httpapi.SetManagedTLSAccess(store.Access)
	httpapi.SetLoginAdmit(panelLoginAdmit(store.Access, func(_ string, role string, _ int64) bool { return role == "admin" }))
	previous := sslAccess
	SetSSLAccess(store.Access)
	defer func() {
		SetSSLAccess(previous)
		httpapi.SetExtraLoginOrigin(nil)
		httpapi.SetManagedTLSAccess(nil)
		httpapi.SetLoginAdmit(nil)
	}()
	auth, err := httpapi.NewAuthHandler(storeIDs, httpapi.AuthConfig{Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: guardConfiguredTransport(origin, auth)}
	go func() {
		_ = server.Serve(liveTransport(ln, nil, func() (*tls.Config, bool) { return sharedPanelTransport(store) }))
	}()
	defer server.Close()
	dialer := net.Dialer{Timeout: time.Second}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, ln.Addr().String())
	}}
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	defer tr.CloseIdleConnections()
	login := func(base string, secure bool) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+"/api/v1/auth/login", strings.NewReader(`{"username":"FixtureAdmin","password":"`+fixturePass+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("login unavailable", err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || len(res.Cookies()) != 2 {
			t.Fatalf("login status %d", res.StatusCode)
		}
		for _, c := range res.Cookies() {
			if c.Secure != secure {
				t.Fatal("incorrect cookie transport")
			}
		}
	}
	login(origin, false)
	if _, err := store.IssueSSL(panelsettings.SSLIssue{Mode: "auto", Surface: "panel", Hostname: hostname}); err != nil {
		t.Fatal(err)
	}
	if err := sslhost.WriteStatus(sslhost.Dir(root, "panel", 0, hostname), "error", "NXDOMAIN"); err != nil {
		t.Fatal(err)
	}
	store.SettleSSL()
	login(origin, false)
	if _, err := store.IssueSSL(panelsettings.SSLIssue{Mode: "manual", Surface: "panel", Hostname: hostname, CertificatePath: "/root/test-cert.crt", PrivateKeyPath: "/root/test-private.key"}); err != nil {
		t.Fatal(err)
	}
	login("https://"+net.JoinHostPort(hostname, strconv.Itoa(port)), true)
	if _, err := store.DisableSSL(1); err != nil {
		t.Fatal(err)
	}
	login(origin, false)
}

func sslFixture(t *testing.T, host string) ([2]string, *x509.CertPool) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("synthetic certificate could not be trusted")
	}
	return [2]string{string(cert), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}, roots
}
