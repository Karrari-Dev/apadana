package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestWireGuardExportHTTPRequiresValidConstructor(t *testing.T) {
	if _, err := NewWireGuardExportHandler(nil, "https://panel.example.invalid"); err == nil {
		t.Fatal("nil service accepted")
	}
	for _, origin := range []string{"", "http://panel.example.invalid:80", "https://panel.example.invalid/path"} {
		if _, err := NewWireGuardExportHandler(new(wgservice.Service), origin); err == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	for _, origin := range []string{"http://panel.example.invalid", "http://panel.example.invalid:8443", "https://panel.example.invalid"} {
		if h, err := NewWireGuardExportHandler(new(wgservice.Service), origin); err != nil || h == nil {
			t.Fatal("explicit canonical HTTP/HTTPS origin rejected")
		}
	}
}

func TestWireGuardExportHTTPRejectsBeforeDomain(t *testing.T) {
	h, err := NewWireGuardExportHandler(new(wgservice.Service), "https://panel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name, method, path, origin, auth, body string
		plain                                  bool
		want                                   int
	}{
		{"noTLS", "GET", "/api/v1/users/1/wireguard/config?node_id=1", "", "", "", true, 400},
		{"method", "POST", "/api/v1/users/1/wireguard/config?node_id=1", "", "", "", false, 405},
		{"unknown", "GET", "/api/v1/users/1/config?node_id=1", "", "", "", false, 404},
		{"zeroUser", "GET", "/api/v1/users/0/wireguard/config?node_id=1", "", "", "", false, 400},
		{"noncanonicalUser", "GET", "/api/v1/users/01/wireguard/config?node_id=1", "", "", "", false, 400},
		{"overflowUser", "GET", "/api/v1/users/9007199254740992/wireguard/config?node_id=1", "", "", "", false, 400},
		{"noNode", "GET", "/api/v1/users/1/wireguard/config", "", "", "", false, 400},
		{"duplicateNode", "GET", "/api/v1/users/1/wireguard/config?node_id=1&node_id=1", "", "", "", false, 400},
		{"unknownQuery", "GET", "/api/v1/users/1/wireguard/config?node_id=1&password=DO-NOT-ECHO", "", "", "", false, 400},
		{"zeroNode", "GET", "/api/v1/users/1/wireguard/config?node_id=0", "", "", "", false, 400},
		{"badQuery", "GET", "/api/v1/users/1/wireguard/config?node_id=%zz", "", "", "", false, 400},
		{"noSession", "GET", "/api/v1/users/1/wireguard/config?node_id=1", "", "", "", false, 401},
		{"badBearer", "GET", "/api/v1/users/1/wireguard/config?node_id=1", "", "Bearer DO-NOT-ECHO", "", false, 401},
		{"crossOrigin", "GET", "/api/v1/users/1/wireguard/config?node_id=1", "https://other.example.invalid", "Bearer " + token, "", false, 403},
		{"unexpectedBody", "GET", "/api/v1/users/1/wireguard/config?node_id=1", "", "Bearer " + token, "DO-NOT-ECHO", false, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if !tc.plain {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.auth != "" {
				r.Header.Set("Authorization", tc.auth)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d want%d", w.Code, tc.want)
			}
			if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("missing sensitive response guards")
			}
			if strings.Contains(w.Body.String(), "DO-NOT-ECHO") {
				t.Fatal("input echoed")
			}
		})
	}
}

func TestWireGuardExportHTTPRejectsAmbiguousAuth(t *testing.T) {
	h, err := NewWireGuardExportHandler(new(wgservice.Service), "https://panel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	for _, duplicateCookie := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/users/1/wireguard/config?node_id=1", nil)
		r.TLS = &tls.ConnectionState{}
		if duplicateCookie {
			r.Header.Set("Cookie", "apadana_session=a; apadana_session=b")
		} else {
			r.Header.Add("Authorization", "Bearer a")
			r.Header.Add("Authorization", "Bearer b")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal("ambiguous credential accepted")
		}
	}
}

func TestWireGuardExportHTTPBoundsAdmissionAndCancellation(t *testing.T) {
	service := new(wgservice.Service)
	h, err := NewWireGuardExportHandler(service, "https://panel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	bounded := h.(*wireGuardExportHandler)
	for range cap(bounded.slots) {
		bounded.slots <- struct{}{}
	}
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/users/1/wireguard/config?node_id=1", nil)
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		return r
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request())
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" {
		t.Fatal("export admission exceeded bound")
	}
	for range cap(bounded.slots) {
		<-bounded.slots
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request().WithContext(ctx))
	if w.Code != 503 {
		t.Fatal("cancelled export reached the domain service")
	}
	if len(bounded.slots) != 0 {
		t.Fatal("cancelled export leaked admission")
	}
}
