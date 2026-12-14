package httpapi

import (
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/wgservice"
)

func TestPanelTransportCanonicalOrigins(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"http-host", "http://panel.example.test", "http://panel.example.test"},
		{"http-port", "http://127.0.0.1:8080/", "http://127.0.0.1:8080"},
		{"http-ipv6", "http://[2001:db8::1]", "http://[2001:db8::1]"},
		{"https-host", "https://panel.example.test", "https://panel.example.test"},
		{"https-port", "https://127.0.0.1:8443/", "https://127.0.0.1:8443"},
		{"empty", "", ""}, {"implicit", "panel.example.test", ""},
		{"ftp", "ftp://panel.example.test", ""}, {"uppercase", "HTTP://panel.example.test", ""},
		{"http-default-port", "http://panel.example.test:80", ""},
		{"https-default-port", "https://panel.example.test:443", ""},
		{"user", "http://admin@panel.example.test", ""},
		{"path", "http://panel.example.test/path", ""},
		{"query", "http://panel.example.test?x=1", ""},
		{"fragment", "http://panel.example.test#x", ""},
		{"zero-port", "http://panel.example.test:0", ""},
		{"padded-port", "http://panel.example.test:0080", ""},
		{"wide-port", "http://panel.example.test:65536", ""},
		{"zone", "http://[fe80::1%25eth0]", ""},
		{"space", "http://panel.example.test ", ""},
		{"host-case", "http://PANEL.example.test", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := canonicalOrigin(tc.input)
			if tc.want == "" {
				if err != ErrInvalid {
					t.Fatal("unsafe configured origin accepted")
				}
			} else if err != nil || got != tc.want {
				t.Fatal("explicit canonical transport rejected")
			}
		})
	}
}

func TestPanelTransportEndpointGuards(t *testing.T) {
	for _, endpoint := range []string{"auth", "users", "export", "catalog"} {
		t.Run(endpoint, func(t *testing.T) {
			for _, tc := range []struct {
				name, origin   string
				tls, forwarded bool
				want           int
			}{
				{"http-plaintext", "http://panel.example.test", false, false, 401},
				{"http-forwarded-https", "http://panel.example.test", false, true, 401},
				{"http-tls-mismatch", "http://panel.example.test", true, false, 400},
				{"https-real-tls", "https://panel.example.test", true, false, 401},
				{"https-forwarded-spoof", "https://panel.example.test", false, true, 400},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var h http.Handler
					var err error
					path := ""
					switch endpoint {
					case "auth":
						h = &authHandler{store: &identity.Store{}, origin: tc.origin, slots: make(chan struct{}, 1)}
						path = "/api/v1/auth/me"
					case "users":
						h, err = NewWireGuardUsersHandler(new(wgservice.Service), tc.origin)
						path = "/api/v1/users"
					case "export":
						h, err = NewWireGuardExportHandler(new(wgservice.Service), tc.origin)
						path = "/api/v1/users/1/wireguard/config?node_id=1"
					case "catalog":
						h, err = NewCatalogHandler(new(wgservice.Service), tc.origin)
						path = "/api/v1/capabilities"
					}
					if err != nil {
						t.Fatal("explicit transport constructor rejected")
					}
					r := httptest.NewRequest("GET", path, nil)
					if tc.tls {
						r.TLS = &tls.ConnectionState{}
					}
					if tc.forwarded {
						r.Header.Set("Forwarded", "proto=https")
						r.Header.Set("X-Forwarded-Proto", "https")
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != tc.want {
						t.Fatalf("status %d want %d", w.Code, tc.want)
					}
					if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
						t.Fatal("private response cacheable")
					}
				})
			}
		})
	}
}

func TestPanelTransportHTTPConstructor(t *testing.T) {
	h, err := NewAuthHandler(&identity.Store{}, AuthConfig{Origin: "http://panel.example.test"})
	if err != nil || h == nil {
		t.Fatal("explicit HTTP constructor rejected")
	}
}

func TestPanelTransportCookieModes(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := "http"
		if secure {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			setAuthCookies(w, "synthetic-token", "synthetic-csrf", time.Now().Add(time.Hour), secure, "")
			cookies := w.Result().Cookies()
			if len(cookies) != 2 {
				t.Fatal("session and CSRF cookies required")
			}
			for _, c := range cookies {
				if c.Secure != secure || c.HttpOnly != (c.Name == "apadana_session") || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
					t.Fatal("transport weakened non-Secure cookie guards")
				}
			}
			w = httptest.NewRecorder()
			clearAuthCookies(w, secure, "")
			cleared := w.Result().Cookies()
			if len(cleared) != 2 {
				t.Fatal("both cookie scopes must be cleared")
			}
			for _, c := range cleared {
				if c.Secure != secure || c.MaxAge >= 0 || c.HttpOnly != (c.Name == "apadana_session") || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
					t.Fatal("logout cookie transport mismatch")
				}
			}
		})
	}
}

func TestPanelTransportHTTPCookieCSRF(t *testing.T) {
	const origin = "http://panel.example.test"
	h, err := NewWireGuardUsersHandler(new(wgservice.Service), origin)
	if err != nil {
		t.Fatal("HTTP configuration rejected")
	}
	var token [32]byte
	for _, tc := range []struct {
		name, origin, csrf string
		duplicate          bool
		want               int
	}{
		{"missing-origin", "", csrfFor(token), false, 403},
		{"foreign-origin", "http://foreign.example.test", csrfFor(token), false, 403},
		{"https-alias", "https://panel.example.test", csrfFor(token), false, 403},
		{"duplicate-origin", origin, csrfFor(token), true, 403},
		{"missing-csrf", origin, "", false, 403},
		{"wrong-csrf", origin, "incorrect", false, 403},
		{"valid-csrf-missing-operation", origin, csrfFor(token), false, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/v1/users", strings.NewReader("{}"))
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: "apadana_session", Value: base64.RawURLEncoding.EncodeToString(token[:])})
			r.AddCookie(&http.Cookie{Name: "apadana_csrf", Value: csrfFor(token)})
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.duplicate {
				r.Header.Add("Origin", tc.origin)
			}
			if tc.csrf != "" {
				r.Header.Set("X-CSRF-Token", tc.csrf)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d want %d", w.Code, tc.want)
			}
		})
	}
}

func TestPanelTransportHTTPAuthPG(t *testing.T) {
	e := authDatabase(t, true)
	response, data := authCall(t, e, e.client, "POST", "/api/v1/auth/setup", map[string]string{"username": "SyntheticAdmin", "password": "SyntheticPassword7", "token": seedSetupToken(t, e)}, nil)
	if response.StatusCode != 201 || len(response.Cookies()) != 2 {
		t.Fatal("actual plaintext setup failed")
	}
	for _, c := range response.Cookies() {
		if c.Secure || c.HttpOnly != (c.Name == "apadana_session") || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
			t.Fatal("HTTP cookies not explicitly non-Secure and strict")
		}
	}
	token, csrf := authField(t, data["access_token"]), authField(t, data["csrf_token"])
	u, _ := url.Parse(e.server.URL)
	if len(e.client.Jar.Cookies(u)) != 2 {
		t.Fatal("HTTP jar did not retain actual cookies")
	}
	response, data = authCall(t, e, e.client, "GET", "/api/v1/auth/me", nil, nil)
	if response.StatusCode != 200 || authField(t, data["csrf_token"]) != csrf {
		t.Fatal("real HTTP cookie session unavailable")
	}
	if len(response.Cookies()) != 1 || response.Cookies()[0].Secure {
		t.Fatal("me minted a TLS-only CSRF cookie in HTTP mode")
	}
	response, data = authCall(t, e, e.client, "PATCH", "/api/v1/auth/me", map[string]string{"current_password": "SyntheticPassword7", "username": "HTTPChangedAdmin", "new_password": ""}, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 200 || len(response.Cookies()) != 2 {
		t.Fatal("real HTTP credential change failed")
	}
	newToken, newCSRF := authField(t, data["access_token"]), authField(t, data["csrf_token"])
	if newToken == token || newCSRF == csrf {
		t.Fatal("HTTP change did not rotate session")
	}
	token, csrf = newToken, newCSRF
	for _, c := range response.Cookies() {
		if c.Secure {
			t.Fatal("HTTP change minted Secure cookie")
		}
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, nil)
	if response.StatusCode != 403 {
		t.Fatal("HTTP logout bypassed CSRF")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, map[string]string{"X-CSRF-Token": csrf, "Origin": "http://foreign.example.test"})
	if response.StatusCode != 403 {
		t.Fatal("HTTP logout accepted foreign origin")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/logout", nil, map[string]string{"X-CSRF-Token": csrf})
	if response.StatusCode != 204 || len(response.Cookies()) != 2 {
		t.Fatal("real HTTP logout failed")
	}
	for _, c := range response.Cookies() {
		if c.Secure || c.MaxAge >= 0 {
			t.Fatal("HTTP logout did not clear actual cookie scope")
		}
	}
	if len(e.client.Jar.Cookies(u)) != 0 {
		t.Fatal("HTTP cookies survived logout")
	}
	bare := e.server.Client()
	bare.Timeout = 10 * time.Second
	response, _ = authCall(t, e, bare, "GET", "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer " + token})
	if response.StatusCode != 401 {
		t.Fatal("revoked HTTP bearer remained valid")
	}
	response, _ = authCall(t, e, e.client, "POST", "/api/v1/auth/login", map[string]string{"username": "HTTPChangedAdmin", "password": "SyntheticPassword7"}, nil)
	if response.StatusCode != 200 || len(response.Cookies()) != 2 {
		t.Fatal("real HTTP login failed")
	}
	for _, c := range response.Cookies() {
		if c.Secure {
			t.Fatal("HTTP login minted Secure cookie")
		}
	}
	if _, err := e.pool.Exec(e.ctx, `UPDATE identity_admins SET mfa_enabled=true`); err != nil {
		t.Fatal("synthetic MFA fixture failed")
	}
	response, _ = authCall(t, e, bare, "POST", "/api/v1/auth/login", map[string]string{"username": "HTTPChangedAdmin", "password": "SyntheticPassword7", "totp_code": "123456"}, nil)
	if response.StatusCode != 503 || len(response.Cookies()) != 0 {
		t.Fatal("HTTP mode bypassed MFA unavailable state")
	}
}

func TestPanelTransportHTTPExportPGStages(t *testing.T) {
	wireGuardExportHTTPPGStages(t, true)
}
