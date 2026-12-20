package panelapi

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/resellersvc"
)

func TestConfiguredTransportAcrossAllSixScenarios(t *testing.T) {
	const origin = "http://203.0.113.10:8443"
	store := panelsettings.NewMemory(8443)
	root := t.TempDir()
	store.SetSSLRoot(root)
	store.SetSubscriptionBinder(func(int) error { return nil })
	if err := store.EnsureSubscription(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetServerAddress("ir-srv.example.com"); err != nil {
		t.Fatal(err)
	}
	subAddr := "ir-sub.example.com"
	if _, err := store.SetSubscription(nil, nil, &subAddr); err != nil {
		t.Fatal(err)
	}

	panelPair, _ := sslFixture(t, "panel.example.com")
	subPair, _ := sslFixture(t, "sub.example.com")
	certs := map[string][2]string{
		"panel.example.com": panelPair,
		"sub.example.com":   subPair,
	}
	store.SetCertificateImporter(func(line string) error {
		req, err := sslhost.ParseImport(line)
		if err != nil {
			return err
		}
		pair := certs[req.Hostname]
		return sslhost.Write(filepath.Join(sslhost.Dir(root, req.Surface, req.ResellerID, req.Hostname), "manual"), pair[0], pair[1])
	})

	doors := func(port int) (resellersvc.DoorAddress, bool) {
		switch port {
		case 32001:
			return resellersvc.DoorAddress{Owner: 7, Host: "rpanel.example.com"}, true
		case 32002:
			return resellersvc.DoorAddress{Owner: 7, Host: "rsub.example.com", Subscription: true}, true
		case 32004:
			return resellersvc.DoorAddress{Owner: 9, Host: "rsub-fallback.example.com", Subscription: true}, true
		}
		return resellersvc.DoorAddress{}, false
	}
	surface := func(kind string, id int64, host string) panelsettings.ResellerSurface {
		if id == 7 && kind == "panel" {
			return panelsettings.ResellerSurface{Host: "rpanel.example.com", TLS: true}
		}
		if id == 9 && kind == "subscription" {
			return panelsettings.ResellerSurface{Host: "rsub-tls.example.com", TLS: true}
		}
		return panelsettings.ResellerSurface{Host: host}
	}
	publicAccess := func(host string) string {
		if mode, _, _ := resellerAuthority(host, doors, surface); mode != "" {
			return mode
		}
		return store.Access(host)
	}

	prevSSL, prevExtra, prevPanel, prevSub := sslAccess, extraAuthority, panelListen, subscriptionListen
	SetSSLAccess(publicAccess)
	SetExtraAuthority(func(host string) bool { return store.PlainAuthority(host) })
	SetPanelListen(func() string { return strconv.Itoa(store.ListenPort()) })
	SetSubscriptionListen(func() string {
		v := store.Read()
		if !v.SubReady || v.SubPort <= 0 || v.SubPort == store.ListenPort() {
			return ""
		}
		return strconv.Itoa(v.SubPort)
	})
	t.Cleanup(func() {
		SetSSLAccess(prevSSL)
		SetExtraAuthority(prevExtra)
		SetPanelListen(prevPanel)
		SetSubscriptionListen(prevSub)
	})

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	panelHandler := guardResellerDoor(guardConfiguredTransport(origin, okHandler), doors, surface)
	subHandler := subscriptionDoor(panelHandler)

	call := func(h http.Handler, scheme, host, path string, local int) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, scheme+"://"+host+path, nil)
		if scheme == "https" {
			r.TLS = &tls.ConnectionState{}
		}
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: local}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	for _, tc := range []struct {
		name   string
		h      http.Handler
		scheme string
		host   string
		path   string
		local  int
		want   int
	}{
		{"s4 sub custom sub address", subHandler, "http", "ir-sub.example.com:2099", "/api/v1/settings/panel/subscription/public", 2099, 200},
		{"s4 sub custom server address", subHandler, "http", "ir-srv.example.com:2099", "/api/v1/sub/tok", 2099, 200},
		{"s4 sub origin ip", subHandler, "http", "203.0.113.10:2099", "/api/v1/sub/tok", 2099, 200},
		{"s4 sub blocks admin api", subHandler, "http", "ir-sub.example.com:2099", "/api/v1/auth/me", 2099, 404},
		{"s4 panel origin ip", panelHandler, "http", "203.0.113.10:8443", "/api/v1/auth/me", 8443, 200},
		{"s4 panel custom server address", panelHandler, "http", "ir-srv.example.com:8443", "/api/v1/auth/me", 8443, 200},
		{"s4 panel rejects sub-only address", panelHandler, "http", "ir-sub.example.com:8443", "/api/v1/auth/me", 8443, 400},
		{"s4 port spoof rejected", panelHandler, "http", "ir-sub.example.com:2099", "/api/v1/auth/me", 8443, 400},
		{"s5 unknown on sub", subHandler, "http", "evil.example.com:2099", "/api/v1/sub/tok", 2099, 400},
		{"s5 unknown on panel", panelHandler, "http", "evil.example.com:8443", "/api/v1/auth/me", 8443, 400},
		{"s6 reseller panel tls", panelHandler, "https", "rpanel.example.com:32001", "/api/v1/auth/me", 32001, 200},
		{"s6 reseller panel http denied", panelHandler, "http", "rpanel.example.com:32001", "/api/v1/auth/me", 32001, 400},
		{"s6 reseller sub http", subHandler, "http", "rsub.example.com:32002", "/api/v1/sub/tok", 32002, 200},
		{"s6 reseller sub tls denied", subHandler, "https", "rsub.example.com:32002", "/api/v1/sub/tok", 32002, 400},
		{"s6 reseller sub tls", subHandler, "https", "rsub-tls.example.com:32004", "/api/v1/sub/tok", 32004, 200},
		{"s6 reseller sub tls http denied", subHandler, "http", "rsub-tls.example.com:32004", "/api/v1/sub/tok", 32004, 400},
		{"s6 admin domain on reseller door denied", subHandler, "http", "ir-sub.example.com:32002", "/api/v1/sub/tok", 32002, 400},
		{"s6 reseller domain on admin sub denied", subHandler, "http", "rsub.example.com:2099", "/api/v1/sub/tok", 2099, 400},
	} {
		if got := call(tc.h, tc.scheme, tc.host, tc.path, tc.local); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	loginOrigin := panelLoginOrigin(origin, publicAccess, func(host string) bool {
		return !strings.HasPrefix(origin, "https://") && store.PlainPanelAuthority(host)
	})
	if !loginOrigin("http://ir-srv.example.com:8443") || loginOrigin("https://ir-srv.example.com:8443") || loginOrigin("http://ir-sub.example.com:8443") || loginOrigin("http://evil.example.com:8443") {
		t.Fatal("s4 loginOrigin mismatch")
	}
	admit := panelLoginAdmit(publicAccess, func(host, role string, _ int64) bool {
		if store.PlainPanelAuthority(host) {
			return role == "admin"
		}
		return false
	})
	if !admit("ir-srv.example.com:8443", "admin", 1) || admit("ir-srv.example.com:8443", "reseller", 7) {
		t.Fatal("s4 loginAdmit mismatch")
	}

	if _, err := store.IssueSSL(panelsettings.SSLIssue{Hostname: "panel.example.com", Surface: "panel", Mode: "manual", CertificatePath: "/root/p.crt", PrivateKeyPath: "/root/p.key"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		h      http.Handler
		scheme string
		host   string
		path   string
		local  int
		want   int
	}{
		{"s1 panel https ok", panelHandler, "https", "panel.example.com:8443", "/api/v1/auth/me", 8443, 200},
		{"s1 panel http denied", panelHandler, "http", "panel.example.com:8443", "/api/v1/auth/me", 8443, 400},
		{"s1 panel ip denied", panelHandler, "http", "203.0.113.10:8443", "/api/v1/auth/me", 8443, 400},
		{"s1 panel custom sub domain denied", panelHandler, "http", "ir-sub.example.com:8443", "/api/v1/auth/me", 8443, 400},
		{"s1 panel custom srv domain denied", panelHandler, "http", "ir-srv.example.com:8443", "/api/v1/auth/me", 8443, 400},
		{"s1 panel port spoof denied", panelHandler, "http", "ir-sub.example.com:2099", "/api/v1/auth/me", 8443, 400},
		{"s1 sub custom sub domain ok", subHandler, "http", "ir-sub.example.com:2099", "/api/v1/settings/panel/subscription/public", 2099, 200},
		{"s1 sub custom srv domain ok", subHandler, "http", "ir-srv.example.com:2099", "/api/v1/sub/tok", 2099, 200},
		{"s1 sub origin ip ok", subHandler, "http", "203.0.113.10:2099", "/api/v1/sub/tok", 2099, 200},
		{"s1 sub https denied when no sub ssl", subHandler, "https", "ir-sub.example.com:2099", "/api/v1/sub/tok", 2099, 400},
		{"s1 sub admin route blocked", subHandler, "http", "ir-sub.example.com:2099", "/api/v1/auth/me", 2099, 404},
		{"s1 sub unknown domain denied", subHandler, "http", "evil.example.com:2099", "/api/v1/sub/tok", 2099, 400},
	} {
		if got := call(tc.h, tc.scheme, tc.host, tc.path, tc.local); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	if _, err := store.IssueSSL(panelsettings.SSLIssue{Hostname: "sub.example.com", Surface: "subscription", Mode: "manual", CertificatePath: "/root/s.crt", PrivateKeyPath: "/root/s.key"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		h      http.Handler
		scheme string
		host   string
		path   string
		local  int
		want   int
	}{
		{"s2 panel https ok", panelHandler, "https", "panel.example.com:8443", "/api/v1/auth/me", 8443, 200},
		{"s2 sub https ok", subHandler, "https", "sub.example.com:2099", "/api/v1/sub/tok", 2099, 200},
		{"s2 sub http denied", subHandler, "http", "sub.example.com:2099", "/api/v1/sub/tok", 2099, 400},
		{"s2 sub custom http denied", subHandler, "http", "ir-sub.example.com:2099", "/api/v1/sub/tok", 2099, 400},
		{"s2 sub origin ip denied", subHandler, "http", "203.0.113.10:2099", "/api/v1/sub/tok", 2099, 400},
		{"s2 sub wrong https denied", subHandler, "https", "ir-sub.example.com:2099", "/api/v1/sub/tok", 2099, 400},
	} {
		if got := call(tc.h, tc.scheme, tc.host, tc.path, tc.local); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	if _, err := store.DisableSSL(2); err != nil {
		t.Fatal(err)
	}
	shared := panelsettings.NewMemory(8443)
	shared.SetSSLRoot(root)
	shared.SetCertificateImporter(func(line string) error {
		req, err := sslhost.ParseImport(line)
		if err != nil {
			return err
		}
		pair := certs[req.Hostname]
		return sslhost.Write(filepath.Join(sslhost.Dir(root, req.Surface, req.ResellerID, req.Hostname), "manual"), pair[0], pair[1])
	})
	if _, err := shared.SetServerAddress("ir-srv.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := shared.IssueSSL(panelsettings.SSLIssue{Hostname: "panel.example.com", Surface: "panel", Mode: "manual", CertificatePath: "/root/p.crt", PrivateKeyPath: "/root/p.key"}); err != nil {
		t.Fatal(err)
	}
	SetSSLAccess(shared.Access)
	SetExtraAuthority(shared.PlainAuthority)
	SetSubscriptionListen(func() string { return "" })
	for _, tc := range []struct {
		name   string
		scheme string
		host   string
		want   int
	}{
		{"s3 shared https ok", "https", "panel.example.com:8443", 200},
		{"s3 shared http denied", "http", "panel.example.com:8443", 400},
		{"s3 shared ip denied", "http", "203.0.113.10:8443", 400},
		{"s3 shared custom srv denied", "http", "ir-srv.example.com:8443", 400},
	} {
		if got := call(panelHandler, tc.scheme, tc.host, "/api/v1/sub/tok", 8443); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}
