package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
)

type apiKeyAdmins interface {
	Authenticate(context.Context, [32]byte) (identity.Admin, error)
}

type apiKeysHandler struct {
	ids    apiKeyAdmins
	keys   apikey.Gate
	origin string
}

func NewAPIKeysHandler(ids apiKeyAdmins, keys apikey.Gate, origin string) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if ids == nil || keys == nil || err != nil {
		return nil, ErrInvalid
	}
	return &apiKeysHandler{ids: ids, keys: keys, origin: canonical}, nil
}

func (h *apiKeysHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	kind, id, ok := apiKeyRoute(r.URL.Path)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	method := http.MethodGet
	scope := "api_keys.read"
	switch kind {
	case "collection":
		if r.Method == http.MethodPost {
			method = http.MethodPost
			scope = "api_keys.write"
		} else if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, POST")
			writeError(w, 405, "method not allowed")
			return
		}
	case "one":
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			writeError(w, 405, "method not allowed")
			return
		}
		method = http.MethodDelete
		scope = "api_keys.write"
	case "rotate":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, 405, "method not allowed")
			return
		}
		method = http.MethodPost
		scope = "api_keys.write"
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, 400, "unexpected query")
		return
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return
	}
	defer clear(access.proof.raw[:])
	if access.keyID != 0 {
		writeError(w, 403, "insufficient scope")
		return
	}
	if method != http.MethodGet && (!allowedOrigin(r, h.origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	admin, err := h.ids.Authenticate(ctx, access.proof.hash)
	if err != nil {
		writeAuthGate(w, err)
		return
	}
	if !apikey.RoleAllows(admin.Role, scope) {
		writeError(w, 403, "admin required")
		return
	}
	note := apiKeyNote(r)
	switch kind {
	case "collection":
		if method == http.MethodGet {
			h.list(w, ctx, admin)
			return
		}
		h.create(w, r, ctx, admin, note)
	case "one":
		h.revoke(w, ctx, admin, id, note)
	case "rotate":
		h.rotate(w, ctx, admin, id, note)
	}
}

func (h *apiKeysHandler) list(w http.ResponseWriter, ctx context.Context, admin identity.Admin) {
	view, err := h.keys.List(ctx, admin)
	if err != nil {
		writeKeyError(w, err)
		return
	}
	if view.Items == nil {
		view.Items = []apikey.Key{}
	}
	if view.Grantable == nil {
		view.Grantable = []string{}
	}
	if view.Max == 0 {
		view.Max = apikey.MaxActive
	}
	writeJSON(w, 200, view)
}

func (h *apiKeysHandler) create(w http.ResponseWriter, r *http.Request, ctx context.Context, admin identity.Admin, note apikey.Note) {
	var body struct {
		Name    string   `json:"name"`
		Scopes  []string `json:"scopes"`
		Expires *int     `json:"expires_in_days"`
	}
	if !readKeyBody(w, r, &body) {
		return
	}
	in, err := apikey.Clean(admin.Role, body.Name, body.Scopes, body.Expires, time.Now())
	if err != nil {
		writeKeyError(w, err)
		return
	}
	issued, err := h.keys.Create(ctx, admin, in, note)
	if err != nil {
		writeKeyError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, issued)
}

func (h *apiKeysHandler) revoke(w http.ResponseWriter, ctx context.Context, admin identity.Admin, id int64, note apikey.Note) {
	item, err := h.keys.Revoke(ctx, admin, id, note)
	if err != nil {
		writeKeyError(w, err)
		return
	}
	writeJSON(w, 200, item)
}

func (h *apiKeysHandler) rotate(w http.ResponseWriter, ctx context.Context, admin identity.Admin, id int64, note apikey.Note) {
	issued, err := h.keys.Rotate(ctx, admin, id, note)
	if err != nil {
		writeKeyError(w, err)
		return
	}
	writeJSON(w, 200, issued)
}

func apiKeyRoute(path string) (string, int64, bool) {
	if path == "/api/v1/api-keys" {
		return "collection", 0, true
	}
	rest := strings.TrimPrefix(path, "/api/v1/api-keys/")
	if rest == path || rest == "" || strings.Contains(rest, "/") && !strings.HasSuffix(rest, "/rotate") {
		return "", 0, false
	}
	kind := "one"
	if strings.HasSuffix(rest, "/rotate") {
		kind = "rotate"
		rest = strings.TrimSuffix(rest, "/rotate")
	}
	if rest == "" || strings.Contains(rest, "/") || len(rest) > 1 && rest[0] == '0' {
		return "", 0, false
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id < 1 || id > 9007199254740991 {
		return "", 0, false
	}
	return kind, id, true
}

func readKeyBody(w http.ResponseWriter, r *http.Request, dest any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil || len(raw) == 0 || json.Unmarshal(raw, dest) != nil {
		writeError(w, 400, "invalid API key request")
		return false
	}
	return true
}

func apiKeyNote(r *http.Request) apikey.Note {
	note := apikey.Note{Agent: r.UserAgent()}
	if addr, err := requestIP(r); err == nil {
		note.IP = addr.String()
	}
	if len(note.Agent) > 512 {
		note.Agent = note.Agent[:512]
	}
	return note
}

func writeKeyError(w http.ResponseWriter, err error) {
	var input apikey.InputError
	switch {
	case errors.As(err, &input):
		writeError(w, 400, input.Text)
	case errors.Is(err, apikey.ErrScope):
		writeError(w, 403, "insufficient scope")
	case errors.Is(err, apikey.ErrCap):
		writeError(w, 400, "active API key limit reached")
	case errors.Is(err, apikey.ErrScopeGone):
		writeError(w, 400, "API key has no remaining grantable scopes")
	case errors.Is(err, apikey.ErrRevoked):
		writeError(w, 400, "API key already revoked")
	case errors.Is(err, apikey.ErrNotFound):
		writeError(w, 404, "API key not found")
	case errors.Is(err, apikey.ErrUnauthenticated):
		writeError(w, 401, "authentication required")
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "API keys unavailable")
	}
}
