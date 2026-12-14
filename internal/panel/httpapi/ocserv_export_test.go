package httpapi

import (
	"crypto/tls"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestAnyConnectExportHTTPRequiresValidConstructor(t *testing.T) {
	if _, err := NewAnyConnectExportHandler(nil, "https://panel.example.invalid"); err == nil {
		t.Fatal("nil service accepted")
	}
	for _, origin := range []string{"", "http://panel.example.invalid:80", "https://panel.example.invalid/path"} {
		if _, err := NewAnyConnectExportHandler(new(wgservice.Service), origin); err == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	for _, origin := range []string{"http://panel.example.invalid", "http://panel.example.invalid:8443", "https://panel.example.invalid"} {
		if h, err := NewAnyConnectExportHandler(new(wgservice.Service), origin); err != nil || h == nil {
			t.Fatal("explicit canonical HTTP/HTTPS origin rejected")
		}
	}
}

func TestAnyConnectExportHTTPRejectsBeforeDomain(t *testing.T) {
	h, err := NewAnyConnectExportHandler(new(wgservice.Service), "https://panel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name, method, path, origin, auth, body string
		plain                                  bool
		want                                   int
	}{
		{"noTLS", "GET", "/api/v1/users/1/anyconnect/export?node_id=1", "", "", "", true, 400},
		{"method", "POST", "/api/v1/users/1/anyconnect/export?node_id=1", "", "", "", false, 405},
		{"unknown", "GET", "/api/v1/users/1/export?node_id=1", "", "", "", false, 404},
		{"zeroUser", "GET", "/api/v1/users/0/anyconnect/export?node_id=1", "", "", "", false, 400},
		{"noncanonicalUser", "GET", "/api/v1/users/01/anyconnect/export?node_id=1", "", "", "", false, 400},
		{"overflowUser", "GET", "/api/v1/users/9007199254740992/anyconnect/export?node_id=1", "", "", "", false, 400},
		{"noNode", "GET", "/api/v1/users/1/anyconnect/export", "", "", "", false, 400},
		{"duplicateNode", "GET", "/api/v1/users/1/anyconnect/export?node_id=1&node_id=1", "", "", "", false, 400},
		{"unknownQuery", "GET", "/api/v1/users/1/anyconnect/export?node_id=1&password=DO-NOT-ECHO", "", "", "", false, 400},
		{"zeroNode", "GET", "/api/v1/users/1/anyconnect/export?node_id=0", "", "", "", false, 400},
		{"badQuery", "GET", "/api/v1/users/1/anyconnect/export?node_id=%zz", "", "", "", false, 400},
		{"noSession", "GET", "/api/v1/users/1/anyconnect/export?node_id=1", "", "", "", false, 401},
		{"badBearer", "GET", "/api/v1/users/1/anyconnect/export?node_id=1", "", "Bearer DO-NOT-ECHO", "", false, 401},
		{"crossOrigin", "GET", "/api/v1/users/1/anyconnect/export?node_id=1", "https://other.example.invalid", "Bearer " + token, "", false, 403},
		{"unexpectedBody", "GET", "/api/v1/users/1/anyconnect/export?node_id=1", "", "Bearer " + token, "DO-NOT-ECHO", false, 400},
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
				t.Fatalf("status %d want %d", w.Code, tc.want)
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
