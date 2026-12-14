package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

type catalogHandler struct {
	service *wgservice.Service
	origin  string
	slots   chan struct{}
}

func NewCatalogHandler(service *wgservice.Service, origin string) (http.Handler, error) {
	canonical, e := canonicalOrigin(origin)
	if service == nil || e != nil {
		return nil, ErrInvalid
	}
	return &catalogHandler{service, canonical, make(chan struct{}, 16)}, nil
}

func catalogRoute(path, rawPath string) (capabilities bool, userID int64, ok bool) {
	if rawPath != "" || len(path) > 128 {
		return false, 0, false
	}
	switch path {
	case "/api/v1/capabilities":
		return true, 0, true
	case "/api/v1/nodes":
		return false, 0, true
	}
	const prefix, suffix = "/api/v1/users/", "/nodes"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false, 0, false
	}
	id, valid := exportPublicID(strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix))
	return false, id, valid
}

func (h *catalogHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	capabilities, userID, valid := catalogRoute(r.URL.Path, r.URL.RawPath)
	if !valid {
		writeError(w, 404, "not found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !wgNoBody(r) {
		writeError(w, 400, "unexpected query or body")
		return
	}
	if h == nil || h.service == nil || h.slots == nil {
		writeError(w, 503, "catalog unavailable")
		return
	}
	if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	proof, ok := serviceProof(w, r, h.origin, "users.read", false)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "catalog busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	c, e := h.service.Catalog(ctx, proof.hash, userID)
	if e != nil {
		writeWGUsersFailure(w, e)
		return
	}
	if ctx.Err() != nil {
		writeError(w, 503, "catalog unavailable")
		return
	}
	if capabilities {
		writeJSON(w, 200, c)
	} else {
		writeJSON(w, 200, c.Nodes)
	}
}
