package panelui

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPanelUIAssetsVerifiedApprovedPages(t *testing.T) {
	h, e := NewHandler()
	if e != nil {
		t.Fatal("compiled approved assets unavailable")
	}
	for _, p := range []string{"/", "/login", "/login/", "/setup/", "/users/", "/users/123/", "/sub/unavailable-test/"} {
		t.Run(p, func(t *testing.T) {
			r := httptest.NewRequest("GET", p, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Body.Len() < 1000 {
				t.Fatal("approved page route unavailable")
			}
			csp := w.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "'sha256-") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || w.Header().Get("X-Frame-Options") != "DENY" {
				t.Fatal("inline bootstrap missing exact hash or frame guard")
			}
			prefixed := WithPublicPrefix(r, "shop")
			w = httptest.NewRecorder()
			h.ServeHTTP(w, prefixed)
			if w.Code != 200 || !strings.Contains(w.Body.String(), "__APADANA_PUBLIC_PREFIX__") || !strings.Contains(w.Body.String(), `forced="shop"`) {
				t.Fatal("path bootstrap missing")
			}
		})
	}
}

func TestPanelUIAssetsRejectTraversalAPIFallbackAndUnknown(t *testing.T) {
	h, e := NewHandler()
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"/api/v1/missing", "/dev/users-review", "/unknown", "/users/01/", "/users/0/", "/users/9007199254740992/", "/users/../login/", "//login/", "/%6cogin/", "/sub/a.b/"} {
		t.Run(p, func(t *testing.T) {
			r := httptest.NewRequest("GET", p, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 404 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "404 page not found") {
				t.Fatal("untrusted route received the stock text or a redirect")
			}
			if p == "/unknown" && !strings.Contains(w.Body.String(), "<html") && !strings.Contains(w.Body.String(), "<!DOCTYPE") && !strings.Contains(w.Body.String(), "<!doctype") {
				t.Fatal("missing page was not the panel card")
			}
		})
	}
}

func TestPanelUIAssetsCacheHeadAndMethod(t *testing.T) {
	h, e := NewHandler()
	if e != nil {
		t.Fatal(e)
	}
	chunk := ""
	for p := range compiledAssets {
		if !strings.HasPrefix(p, "_next/static/") || !strings.HasSuffix(p, ".js") {
			continue
		}
		requestPath := (&url.URL{Path: "/" + p}).EscapedPath()
		response := httptest.NewRecorder()
		h.ServeHTTP(response, httptest.NewRequest("GET", requestPath, nil))
		if response.Code != 200 || response.Body.Len() == 0 || !strings.Contains(response.Header().Get("Cache-Control"), "immutable") || response.Header().Get("ETag") == "" {
			t.Fatalf("immutable asset unavailable: %s (%d)", requestPath, response.Code)
		}
		if chunk == "" {
			chunk = requestPath
		}
	}
	if chunk == "" {
		t.Fatal("no bundled script")
	}
	r := httptest.NewRequest("GET", chunk, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() == 0 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") || w.Header().Get("ETag") == "" {
		t.Fatal("immutable asset unavailable")
	}
	r = httptest.NewRequest("GET", chunk, nil)
	r.Header.Set("If-None-Match", w.Header().Get("ETag"))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 304 || w.Body.Len() != 0 {
		t.Fatal("asset cache validation failed")
	}
	r = httptest.NewRequest("HEAD", "/login/", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("HEAD invalid")
	}
	r = httptest.NewRequest("POST", "/users/", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 405 || strings.Contains(w.Body.String(), "method not allowed") || strings.Contains(w.Body.String(), "404 page not found") || w.Header().Get("Location") != "" {
		t.Fatal("UI mutation accepted")
	}
}

func TestPanelUIAssetsStaticAndDynamicFlightRemainText(t *testing.T) {
	h, e := NewHandler()
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"/users.txt", "/users/index.txt", "/users/123.txt", "/users/123/index.txt", "/sub/test_token/index.txt"} {
		t.Run(p, func(t *testing.T) {
			r := httptest.NewRequest("GET", p+"?_rsc=synthetic", nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || w.Body.Len() == 0 || strings.HasPrefix(w.Body.String(), "<!DOCTYPE") {
				t.Fatal("Flight navigation was missing or replaced with HTML")
			}
		})
	}
}

func TestPanelUIAssetsRejectCorruptCompiledInventory(t *testing.T) {
	for _, specs := range []map[string]assetSpec{nil, {"../secret": {}}, {"login/index.html": {size: 1, sha: strings.Repeat("0", 64), packed: "not base64"}}} {
		if h, e := loadAssets(specs); e != ErrAssets || h != nil {
			t.Fatal("corrupt compiled asset inventory accepted")
		}
	}
}
