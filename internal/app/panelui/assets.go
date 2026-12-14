package panelui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrAssets = errors.New("compiled panel UI unavailable")

type assetSpec struct {
	size                      int
	sha, packed, scriptHashes string
}
type asset struct {
	raw                            []byte
	sha, contentType, scriptHashes string
}
type handler struct{ files map[string]asset }

var once sync.Once
var ready *handler
var loadError error

func NewHandler() (http.Handler, error) {
	once.Do(func() { ready, loadError = loadAssets(compiledAssets) })
	if loadError != nil {
		return nil, loadError
	}
	return ready, nil
}

func assetName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\%?#\x00") || path.Clean(name) != name || strings.HasPrefix(name, "../") || strings.Contains(name, "/../") || name == ".." {
		return false
	}
	for _, c := range name {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
func contentType(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".png":
		return "image/png"
	case ".webp":
		return "image/webp"
	}
	return "application/octet-stream"
}
func loadAssets(specs map[string]assetSpec) (*handler, error) {
	if len(specs) < 1 || len(specs) > 256 {
		return nil, ErrAssets
	}
	h := &handler{files: make(map[string]asset, len(specs))}
	total := 0
	for name, spec := range specs {
		if !assetName(name) || spec.size < 0 || spec.size > 2<<20 || len(spec.sha) != 64 {
			return nil, ErrAssets
		}
		packed, e := base64.StdEncoding.Strict().DecodeString(spec.packed)
		if e != nil || len(packed) > 2<<20 {
			return nil, ErrAssets
		}
		z, e := gzip.NewReader(bytes.NewReader(packed))
		if e != nil {
			return nil, ErrAssets
		}
		raw, e := io.ReadAll(io.LimitReader(z, int64(spec.size)+1))
		ce := z.Close()
		if e != nil || ce != nil || len(raw) != spec.size {
			return nil, ErrAssets
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != spec.sha {
			return nil, ErrAssets
		}
		total += len(raw)
		if total > 8<<20 {
			return nil, ErrAssets
		}
		h.files[name] = asset{raw, spec.sha, contentType(name), spec.scriptHashes}
	}
	for _, required := range []string{"index.html", "login/index.html", "setup/index.html", "users/index.html", "users/_/index.html", "sub/_/index.html", "404.html"} {
		if _, ok := h.files[required]; !ok {
			return nil, ErrAssets
		}
	}
	return h, nil
}

func (h *handler) resolve(p string) (string, bool) {
	if p == "/" {
		return "index.html", true
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || path.Clean(p) != strings.TrimSuffix(p, "/") {
		return "", false
	}
	name := strings.TrimPrefix(p, "/")
	if !assetName(strings.TrimSuffix(name, "/")) || strings.HasPrefix(name, "api/") || strings.HasPrefix(name, "dev/") {
		return "", false
	}
	if _, ok := h.files[name]; ok {
		return name, true
	}
	if _, ok := h.files[strings.TrimSuffix(name, "/")+"/index.html"]; ok {
		return strings.TrimSuffix(name, "/") + "/index.html", true
	}

	flight := false
	if strings.HasSuffix(name, "/index.txt") {
		name = strings.TrimSuffix(name, "/index.txt")
		flight = true
	} else if strings.HasSuffix(name, ".txt") {
		name = strings.TrimSuffix(name, ".txt")
		flight = true
	}
	if flight {
		if _, ok := h.files[name+"/index.txt"]; ok {
			return name + "/index.txt", true
		}
	}
	parts := strings.Split(strings.Trim(name, "/"), "/")
	if len(parts) == 2 && parts[0] == "users" {
		n, e := strconv.ParseInt(parts[1], 10, 64)
		if e == nil && n > 0 && n <= 9007199254740991 && strconv.FormatInt(n, 10) == parts[1] {
			if flight {
				return "users/_/index.txt", true
			}
			return "users/_/index.html", true
		}
	}

	if len(parts) == 2 && parts[0] == "sub" && len(parts[1]) <= 128 {
		for _, c := range parts[1] {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return "", false
			}
		}
		if flight {
			return "sub/_/index.txt", true
		}
		return "sub/_/index.html", true
	}
	return "", false
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		h.writeMissing(w, r, http.StatusMethodNotAllowed)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		if r.Method != "HEAD" {
			_, _ = w.Write([]byte(`{"detail":"not found"}`))
		}
		return
	}
	if h == nil || r.URL.RawPath != "" || len(r.URL.Path) > 512 || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		h.writeMissing(w, r, http.StatusNotFound)
		return
	}
	name, ok := h.resolve(r.URL.Path)
	if !ok {
		h.writeMissing(w, r, http.StatusNotFound)
		return
	}
	a, ok := h.files[name]
	if !ok {
		h.writeMissing(w, r, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("ETag", `"`+a.sha+`"`)
	if strings.HasPrefix(name, "_next/static/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Del("Pragma")
	}
	if strings.HasSuffix(name, ".html") {
		body, csp := h.page(name, r, a)
		w.Header().Set("Content-Security-Policy", csp)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
		return
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.raw))
}

type prefixKey struct{}
type openLoginKey struct{}

func Missing(w http.ResponseWriter, r *http.Request) {
	if ready == nil || r == nil {
		http.NotFound(w, r)
		return
	}
	ready.writeMissing(w, r, http.StatusNotFound)
}

func WithOpenLogin(r *http.Request) *http.Request {
	if r == nil {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), openLoginKey{}, true))
}

func openLogin(r *http.Request) bool {
	ready, _ := r.Context().Value(openLoginKey{}).(bool)
	return ready
}

func (h *handler) writeMissing(w http.ResponseWriter, r *http.Request, status int) {
	if h == nil || r == nil {
		http.NotFound(w, r)
		return
	}
	a, ok := h.files["404.html"]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	if status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", "GET, HEAD")
	}
	body, csp := h.page("404.html", r, a)
	if status == http.StatusMethodNotAllowed {
		body, csp = addPageScript(body, csp, "window.__APADANA_HTTP_STATUS__=405")
	}
	if openLogin(r) && publicPrefix(r) == "" {
		body, csp = addPageScript(body, csp, "window.__APADANA_LOGIN_READY__=1")
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	if r.Method != "HEAD" {
		_, _ = w.Write(body)
	}
}

func WithPublicPrefix(r *http.Request, prefix string) *http.Request {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" || r == nil {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), prefixKey{}, prefix))
}

func publicPrefix(r *http.Request) string {
	prefix, _ := r.Context().Value(prefixKey{}).(string)
	return prefix
}

func (h *handler) page(name string, r *http.Request, a asset) ([]byte, string) {
	body := a.raw
	csp := "default-src 'self'; script-src 'self' " + a.scriptHashes
	prefix := publicPrefix(r)
	if prefix != "" && strings.HasSuffix(name, ".html") {
		script := prefixBootstrap(prefix)
		body = injectBootstrap(body, script)
		sum := sha256.Sum256([]byte(script))
		csp += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	csp += "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	return body, csp
}

func prefixBootstrap(prefix string) string {
	return `(function(){try{var forced="` + prefix + `";window.__APADANA_PUBLIC_PREFIX__=forced;var parts=location.pathname.split("/").filter(Boolean);if(!parts.length)return;var root="/"+forced;var path=location.pathname;if(path!==root&&path!==root+"/"&&path.indexOf(root+"/")!==0)return;var stripped=(path===root||path===root+"/")?"/":path.slice(root.length);if(!stripped)stripped="/";if(stripped!=="/"&&stripped.slice(-1)!=="/")stripped+="/";history.replaceState(history.state||{},"",stripped+location.search+location.hash);}catch(e){}})();`
}

func injectBootstrap(raw []byte, script string) []byte {
	tag := []byte("<script>" + script + "</script>")
	if i := bytes.Index(raw, []byte("<head>")); i >= 0 {
		i += len("<head>")
		out := make([]byte, 0, len(raw)+len(tag))
		out = append(out, raw[:i]...)
		out = append(out, tag...)
		return append(out, raw[i:]...)
	}
	return append(tag, raw...)
}

func addPageScript(raw []byte, csp, script string) ([]byte, string) {
	sum := sha256.Sum256([]byte(script))
	return injectBootstrap(raw, script), csp + " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
