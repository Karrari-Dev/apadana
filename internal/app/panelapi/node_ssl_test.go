package panelapi

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/panelsettings"
)

func TestManagedNodeTLSActivatesOnTheFixedListener(t *testing.T) {
	const host = "fixture.example.test"
	pair, trust := sslFixture(t, host)
	dir := t.TempDir()
	store := panelsettings.NewMemory(8443)
	store.SetSSLRoot(dir)
	store.SetCertificateIssuer(func(string) error { return nil })
	boot := "http://127.0.0.1:8443"
	server, listener, _, err := openNodeDoor(context.Background(), "127.0.0.1", boot, nil, func() (*tls.Config, bool) {
		return certificateConfig(store, "panel", 0), true
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	dial := &net.Dialer{Timeout: time.Second}
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial.DialContext(ctx, network, listener.Addr().String())
		},
	}
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	call := func(scheme, name, method, path string, want int) {
		t.Helper()
		address := scheme + "://" + net.JoinHostPort(name, strconv.Itoa(nodeendpoint.Port)) + path
		req, err := http.NewRequest(method, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if want == 0 && err != nil {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %d; want %d", method, address, res.StatusCode, want)
		}
	}
	call("http", host, "POST", "/api/v1/agent/heartbeat", 204)
	call("https", host, "GET", "/api/v1/agent/enroll", 0)
	if _, err := store.IssueSSL(panelsettings.SSLIssue{Mode: "auto", Surface: "panel", Hostname: host}); err != nil {
		t.Fatal(err)
	}
	material := sslhost.Dir(dir, "panel", 0, host)
	if err := sslhost.Write(material, pair[0], pair[1]); err != nil {
		t.Fatal(err)
	}
	if err := sslhost.WriteStatus(material, "active", ""); err != nil {
		t.Fatal(err)
	}
	store.SettleSSL()
	wantOrigin := "https://" + host + ":8000"
	if actual := store.NodeOrigin(boot); actual != wantOrigin {
		t.Fatalf("node origin %q != %q", actual, wantOrigin)
	}
	call("https", host, "POST", "/api/v1/agent/enroll", 204)
	call("https", host, "POST", "/api/v1/agent/heartbeat", 204)
	call("https", "unmatched.example.test", "POST", "/api/v1/agent/enroll", 0)
	call("https", host, "GET", "/api/v1/auth/status", 404)
	call("http", host, "POST", "/api/v1/agent/enroll", 426)
	call("http", host, "POST", "/api/v1/agent/heartbeat", 204)
	if _, err := store.DisableSSL(1); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(store.NodeOrigin(boot), "https://") {
		t.Fatal("disabled certificate remains advertised")
	}
	call("http", host, "POST", "/api/v1/agent/heartbeat", 204)
}
