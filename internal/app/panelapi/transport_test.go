package panelapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPanelConfigExplicitHTTPAndOptionalHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
		want bool
	}{
		{"http-omitted-pair", func(m map[string]any) {
			m["origin"] = "http://api.example.test:8080"
			delete(m, "tls_certificate_file")
			delete(m, "tls_private_key_file")
		}, true},
		{"http-empty-pair", func(m map[string]any) {
			m["origin"] = "http://api.example.test"
			m["tls_certificate_file"] = ""
			m["tls_private_key_file"] = ""
		}, true},
		{"http-ipv6", func(m map[string]any) {
			m["origin"] = "http://[2001:db8::1]:8080"
			m["tls_certificate_file"] = ""
			m["tls_private_key_file"] = ""
		}, true},
		{"http-extra-tls-pair", func(m map[string]any) { m["origin"] = "http://api.example.test" }, false},
		{"http-half-pair", func(m map[string]any) { m["origin"] = "http://api.example.test"; delete(m, "tls_private_key_file") }, false},
		{"https-missing-pair", func(m map[string]any) { delete(m, "tls_certificate_file"); delete(m, "tls_private_key_file") }, false},
		{"https-empty-pair", func(m map[string]any) { m["tls_certificate_file"] = ""; m["tls_private_key_file"] = "" }, false},
		{"http-default-port", func(m map[string]any) {
			m["origin"] = "http://api.example.test:80"
			m["tls_certificate_file"] = ""
			m["tls_private_key_file"] = ""
		}, false},
		{"https-default-port", func(m map[string]any) { m["origin"] = "https://api.example.test:443" }, false},
		{"http-null-cert", func(m map[string]any) {
			m["origin"] = "http://api.example.test"
			m["tls_certificate_file"] = nil
			m["tls_private_key_file"] = ""
		}, false},
		{"http-unknown-key", func(m map[string]any) {
			m["origin"] = "http://api.example.test"
			delete(m, "tls_certificate_file")
			delete(m, "tls_private_key_file")
			m["skip_verify"] = true
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := configFixture()
			tc.edit(v)
			out, err := parseConfig(configBytes(t, v))
			if (err == nil) != tc.want || !tc.want && out.NodeID != "" {
				t.Fatal("configured transport validation did not match")
			}
		})
	}
}

func TestPanelHTTPNeedsNoTLSFileIO(t *testing.T) {
	got, err := loadTLS(Config{Origin: "http://api.example.test:8080"})
	if err != nil || got != nil {
		t.Fatal("explicit HTTP tried to require TLS material")
	}
	for _, c := range []Config{
		{Origin: "http://api.example.test", TLSCertificateFile: "/nonexistent/cert.pem"},
		{Origin: "http://api.example.test", TLSPrivateKeyFile: "/nonexistent/key.pem"},
		{Origin: "http://api.example.test", TLSCertificateFile: "/nonexistent/cert.pem", TLSPrivateKeyFile: "/nonexistent/key.pem"},
		{Origin: "https://api.example.test"},
		{Origin: "ftp://api.example.test"},
	} {
		if cfg, err := loadTLS(c); cfg != nil || err != ErrConfig {
			t.Fatal("invalid transport/TLS material combination accepted")
		}
	}
}

func TestPanelTransportExactAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, origin, host string
		want               bool
	}{
		{"wrong-port", "http://api.example.test:8080", "api.example.test:8081", false},
		{"missing-port", "http://api.example.test:8080", "api.example.test", false},
		{"ipv6-current", "http://[2001:db8::1]:8080", "[2001:db8::1]:8080", true},
		{"ipv6-foreign", "http://[2001:db8::1]:8080", "[2001:db8::2]:8080", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.Host = tc.host
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Forwarded-Host", strings.TrimPrefix(tc.origin, "http://"))
			if configuredTransport(r, tc.origin) != tc.want {
				t.Fatal("actual authority did not match configured authority")
			}
		})
	}
}

func TestResellerPanelStaysPlaintext(t *testing.T) {
	SetExtraAuthority(func(host string) bool { return host == "shop.example.test:9443" })
	t.Cleanup(func() { SetExtraAuthority(nil) })
	origin := "https://panel.example.test:8443"
	plain := httptest.NewRequest("GET", "/", nil)
	plain.Host = "shop.example.test:9443"
	if !configuredTransport(plain, origin) {
		t.Fatal("reseller http was rejected")
	}
	plain.TLS = &tls.ConnectionState{}
	if configuredTransport(plain, origin) {
		t.Fatal("reseller tls was accepted")
	}
	foreign := httptest.NewRequest("GET", "/", nil)
	foreign.Host = "other.example.test:9443"
	if configuredTransport(foreign, origin) {
		t.Fatal("a foreign host was accepted")
	}
	main := httptest.NewRequest("GET", "/", nil)
	main.Host = "panel.example.test:8443"
	if configuredTransport(main, origin) {
		t.Fatal("plaintext on the https panel was accepted")
	}
}

func TestPanelTransportAllowsTheReplacementPort(t *testing.T) {
	SetPanelListen(func() string { return "8444" })
	t.Cleanup(func() { SetPanelListen(nil) })
	origin := "http://api.example.test:8443"
	next := httptest.NewRequest("GET", "/", nil)
	next.Host = "api.example.test:8444"
	if !configuredTransport(next, origin) {
		t.Fatal("replacement port")
	}
	other := httptest.NewRequest("GET", "/", nil)
	other.Host = "api.example.test:9443"
	if configuredTransport(other, origin) {
		t.Fatal("unrelated port")
	}
	foreign := httptest.NewRequest("GET", "/", nil)
	foreign.Host = "other.example.test:8444"
	if configuredTransport(foreign, origin) {
		t.Fatal("foreign host")
	}
}

func TestSubscriptionPortFollowsTheSavedHost(t *testing.T) {
	SetSubscriptionListen(func() string { return "8445" })
	t.Cleanup(func() { SetSubscriptionListen(nil) })
	origin := "http://api.example.test:8443"
	page := httptest.NewRequest("GET", "/sub2/token", nil)
	page.Host = "api.example.test:8445"
	if !configuredTransport(page, origin) {
		t.Fatal("subscription port")
	}
	other := httptest.NewRequest("GET", "/", nil)
	other.Host = "api.example.test:9443"
	if configuredTransport(other, origin) {
		t.Fatal("unrelated port")
	}
	foreign := httptest.NewRequest("GET", "/", nil)
	foreign.Host = "other.example.test:8445"
	if configuredTransport(foreign, origin) {
		t.Fatal("foreign host")
	}
	SetSubscriptionListen(func() string { return "443" })
	closed := httptest.NewRequest("GET", "/", nil)
	closed.Host = "api.example.test:443"
	if !configuredTransport(closed, origin) {
		t.Fatal("port 443")
	}
}

func TestSubscriptionDoorKeepsAdminAPIsOff(t *testing.T) {
	door := subscriptionDoor(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	admin := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	got := httptest.NewRecorder()
	door.ServeHTTP(got, admin)
	if got.Code != http.StatusNotFound {
		t.Fatal(got.Code)
	}
	portal := httptest.NewRequest(http.MethodGet, "/api/v1/sub/"+strings.Repeat("ab", 32), nil)
	got = httptest.NewRecorder()
	door.ServeHTTP(got, portal)
	if got.Code != http.StatusNoContent {
		t.Fatal(got.Code)
	}
	page := httptest.NewRequest(http.MethodGet, "/sub2/"+strings.Repeat("ab", 32), nil)
	got = httptest.NewRecorder()
	door.ServeHTTP(got, page)
	if got.Code != http.StatusNoContent {
		t.Fatal(got.Code)
	}
	pubSub := httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/subscription/public", nil)
	got = httptest.NewRecorder()
	door.ServeHTTP(got, pubSub)
	if got.Code != http.StatusNoContent {
		t.Fatal(got.Code)
	}
	for _, blocked := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/api/v1/settings/panel/subscription/public", nil),
		httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/public", nil),
		httptest.NewRequest(http.MethodGet, "/api/v1/settings/panel/subscription", nil),
	} {
		got = httptest.NewRecorder()
		door.ServeHTTP(got, blocked)
		if got.Code != http.StatusNotFound {
			t.Fatalf("%s %s: %d", blocked.Method, blocked.URL.Path, got.Code)
		}
	}
}

func TestPanelLoginOriginFollowsTheOpenPort(t *testing.T) {
	SetPanelListen(func() string { return "2000" })
	t.Cleanup(func() { SetPanelListen(nil) })
	const saved = "http://api.example.test:8443"
	if !AcceptPanelOrigin(saved, "http://api.example.test:2000") {
		t.Fatal("open port")
	}
	for _, candidate := range []string{"", saved, "http://api.example.test:8444", "http://other.example.test:2000", "https://api.example.test:2000", "http://api.example.test:2000/login", "http://api.example.test:443"} {
		if AcceptPanelOrigin(saved, candidate) {
			t.Fatal("rejected origin")
		}
	}
	SetPanelListen(func() string { return "443" })
	if !AcceptPanelOrigin(saved, "http://api.example.test:443") {
		t.Fatal("port 443")
	}
}

func TestPanelTransportOuterGuardForAllRoutes(t *testing.T) {
	for _, route := range []struct{ name, path string }{
		{"ui", "/users"}, {"auth", "/api/v1/auth/login"},
		{"users", "/api/v1/users"}, {"unknown-api", "/api/v1/unknown"},
	} {
		t.Run(route.name, func(t *testing.T) {
			const origin = "http://api.example.test:8080"
			called := false
			h := guardConfiguredTransport(origin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusNoContent)
			}))
			r := httptest.NewRequest("GET", route.path, nil)
			r.Host = "foreign.invalid:8080"
			r.Header.Set("Origin", origin)
			r.Header.Set("Forwarded", "host=api.example.test:8080;proto=http")
			r.Header.Set("X-Forwarded-Host", "api.example.test:8080")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || called {
				t.Fatal("foreign authority reached a routed handler")
			}
			r.Host = "api.example.test:8080"
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusNoContent || !called {
				t.Fatal("matching actual authority did not reach route")
			}
		})
	}
}

func TestPanelTransportActualHTTPAndBrowserTLSAlgorithms(t *testing.T) {
	for _, algorithm := range []string{"http", "p256", "rsa2048"} {
		t.Run(algorithm, func(t *testing.T) {
			observed := make(chan bool, 1)
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observed <- r.TLS != nil
				w.WriteHeader(http.StatusNoContent)
			}))
			origin := "http://" + s.Listener.Addr().String()
			var cfg *tls.Config
			client := &http.Client{Timeout: 3 * time.Second}
			if algorithm != "http" {
				var key any
				if algorithm == "p256" {
					v, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					if err != nil {
						t.Fatal("synthetic P256 generation failed")
					}
					key = v
				} else {
					v, err := rsa.GenerateKey(rand.Reader, 2048)
					if err != nil {
						t.Fatal("synthetic RSA generation failed")
					}
					key = v
				}
				template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic browser-compatible transport"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
				var public any
				switch v := key.(type) {
				case *ecdsa.PrivateKey:
					public = &v.PublicKey
				case *rsa.PrivateKey:
					public = &v.PublicKey
				}
				der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
				if err != nil {
					t.Fatal("synthetic certificate generation failed")
				}
				leaf, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal("synthetic certificate parse failed")
				}
				cfg = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}}
				roots := x509.NewCertPool()
				roots.AddCert(leaf)
				tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
				defer tr.CloseIdleConnections()
				client.Transport = tr
				origin = "https://" + s.Listener.Addr().String()
			}
			listener, err := configuredListener(origin, s.Listener, cfg)
			if err != nil {
				s.Listener.Close()
				t.Fatal("configured transport listener rejected")
			}
			s.Listener = listener
			s.Start()
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", origin+"/", nil)
			response, err := client.Do(req)
			if err != nil {
				t.Fatal("actual configured transport request failed")
			}
			response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				t.Fatal("actual transport status mismatch")
			}
			select {
			case secure := <-observed:
				if secure != (algorithm != "http") {
					t.Fatal("actual request transport marker mismatch")
				}
			case <-ctx.Done():
				t.Fatal("actual request observation unavailable")
			}
		})
	}
}

func TestPanelConfiguredListenerRejectsTransportConfusion(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("loopback listener unavailable")
	}
	defer l.Close()
	for _, tc := range []struct {
		origin   string
		listener net.Listener
		cfg      *tls.Config
	}{
		{"https://api.example.test", l, nil},
		{"http://api.example.test", l, &tls.Config{MinVersion: tls.VersionTLS12}},
		{"ftp://api.example.test", l, nil},
		{"http://api.example.test", nil, nil},
	} {
		if got, err := configuredListener(tc.origin, tc.listener, tc.cfg); got != nil || !errors.Is(err, ErrConfig) {
			t.Fatal("transport confusion accepted")
		}
	}
}

func TestDedicatedPanelKeepsCustomerRoutesOffTheAdminPort(t *testing.T) {
	for _, path := range []string{"/sub", "/sub/token", "/portal/token", "/api/v1/sub/token", "/api/v1/sub/token/openvpn"} {
		if !subscriptionRoute(path, "portal") {
			t.Errorf("missing public subscription route %s", path)
		}
	}
	for _, path := range []string{"/", "/login/", "/api/v1/users/4/subscription", "/portal-settings", "/api/v1/submarine"} {
		if subscriptionRoute(path, "portal") {
			t.Errorf("admin path matched: %s", path)
		}
	}
}
