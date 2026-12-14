package httpapi

import (
	"crypto/tls"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestL2TPExportHTTPRequiresValidConstructor(t *testing.T) {
	if _, err := NewL2TPExportHandler(nil, "https://panel.example.invalid"); err == nil {
		t.Fatal("nil service accepted")
	}
	if h, err := NewL2TPExportHandler(new(wgservice.Service), "https://panel.example.invalid"); err != nil || h == nil {
		t.Fatal("explicit canonical origin rejected")
	}
}

func TestL2TPExportHTTPRejectsBeforeDomain(t *testing.T) {
	h, err := NewL2TPExportHandler(new(wgservice.Service), "https://panel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name, method, path, origin, auth, body string
		plain                                  bool
		want                                   int
	}{
		{"noTLS", "GET", "/api/v1/users/1/l2tp/export?node_id=1", "", "", "", true, 400},
		{"method", "POST", "/api/v1/users/1/l2tp/export?node_id=1", "", "", "", false, 405},
		{"unknown", "GET", "/api/v1/users/1/export?node_id=1", "", "", "", false, 404},
		{"noNode", "GET", "/api/v1/users/1/l2tp/export", "", "", "", false, 400},
		{"unknownQuery", "GET", "/api/v1/users/1/l2tp/export?node_id=1&password=DO-NOT-ECHO", "", "", "", false, 400},
		{"noSession", "GET", "/api/v1/users/1/l2tp/export?node_id=1", "", "", "", false, 401},
		{"badBearer", "GET", "/api/v1/users/1/l2tp/export?node_id=1", "", "Bearer DO-NOT-ECHO", "", false, 401},
		{"crossOrigin", "GET", "/api/v1/users/1/l2tp/export?node_id=1", "https://other.example.invalid", "Bearer " + token, "", false, 403},
		{"unexpectedBody", "GET", "/api/v1/users/1/l2tp/export?node_id=1", "", "Bearer " + token, "DO-NOT-ECHO", false, 400},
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
			if strings.Contains(w.Body.String(), "DO-NOT-ECHO") {
				t.Fatal("input echoed")
			}
		})
	}
}
