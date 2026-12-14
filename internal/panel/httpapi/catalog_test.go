package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestWGProductCatalogRouteBoundary(t *testing.T) {
	for _, tc := range []struct {
		path, raw string
		caps      bool
		id        int64
		ok        bool
	}{
		{"/api/v1/capabilities", "", true, 0, true},
		{"/api/v1/nodes", "", false, 0, true},
		{"/api/v1/users/12/nodes", "", false, 12, true},
		{"/api/v1/users/01/nodes", "", false, 0, false},
		{"/api/v1/users/0/nodes", "", false, 0, false},
		{"/api/v1/users/9007199254740992/nodes", "", false, 0, false},
		{"/api/v1/users/12/nodes/", "", false, 0, false},
		{"/api/v1/users/1/other/nodes", "", false, 0, false},
		{"/api/v1/nodes", "/api/v1/%6eodes", false, 0, false},
	} {
		t.Run(tc.path+tc.raw, func(t *testing.T) {
			caps, id, ok := catalogRoute(tc.path, tc.raw)
			if caps != tc.caps || ok != tc.ok || ok && id != tc.id {
				t.Fatal("noncanonical catalog selector accepted")
			}
		})
	}
}

func TestWGProductCatalogHTTPReadGuards(t *testing.T) {
	h, e := NewCatalogHandler(new(wgservice.Service), wgHTTPTestOrigin)
	if e != nil {
		t.Fatal("constructor failed")
	}
	for _, tc := range []struct {
		name, method, path string
		edit               func(*http.Request)
		want               int
	}{
		{"method", "POST", "/api/v1/capabilities", nil, 405},
		{"plaintext", "GET", "/api/v1/capabilities", func(r *http.Request) { r.TLS = nil }, 400},
		{"noauth", "GET", "/api/v1/nodes", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"origin", "GET", "/api/v1/nodes", func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") }, 403},
		{"query", "GET", "/api/v1/users/1/nodes?debug=1", nil, 400},
		{"emptyquery", "GET", "/api/v1/nodes?", nil, 400},
		{"body", "GET", "/api/v1/nodes", func(r *http.Request) { r.ContentLength = 3 }, 400},
		{"route", "GET", "/api/v1/nodes/anything", nil, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := wgHTTPTestRequest(tc.method, tc.path, "")
			if tc.edit != nil {
				tc.edit(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d", w.Code, tc.want)
			}
			if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatal("private read cached")
			}
		})
	}
}
