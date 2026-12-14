package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

type wireGuardExportHandler struct {
	service *wgservice.Service
	origin  string
	slots   chan struct{}
}

func (wireGuardExportHandler) String() string               { return "httpapi.WireGuardExportHandler[redacted]" }
func (wireGuardExportHandler) GoString() string             { return "httpapi.WireGuardExportHandler[redacted]" }
func (h wireGuardExportHandler) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, h.String()) }

func NewWireGuardExportHandler(service *wgservice.Service, origin string) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if service == nil || err != nil {
		return nil, ErrInvalid
	}
	return &wireGuardExportHandler{service: service, origin: canonical, slots: make(chan struct{}, 16)}, nil
}

func exportPublicID(text string) (int64, bool) {
	if len(text) < 1 || len(text) > 16 {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil && n > 0 && n <= 9007199254740991 && strconv.FormatInt(n, 10) == text
}

func (h *wireGuardExportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h == nil || h.service == nil || h.slots == nil {
		writeError(w, 503, "configuration export unavailable")
		return
	}
	const prefix = "/api/v1/users/"
	const suffix = "/wireguard/config"
	path := r.URL.Path
	if len(path) > 512 {
		writeError(w, 414, "request path too long")
		return
	}
	if r.URL.RawPath != "" || !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		writeError(w, 404, "not found")
		return
	}
	idText := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	if strings.Contains(idText, "/") {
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
	userID, valid := exportPublicID(idText)
	if !valid {
		writeError(w, 400, "invalid user identifier")
		return
	}
	if len(r.URL.RawQuery) > 256 {
		writeError(w, 400, "invalid node selector")
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query["node_id"]) != 1 {
		writeError(w, 400, "invalid node selector")
		return
	}
	nodeID, valid := exportPublicID(query["node_id"][0])
	if !valid {
		writeError(w, 400, "invalid node selector")
		return
	}
	if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}

	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		writeError(w, 400, "unexpected request body")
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
		writeError(w, 503, "configuration export busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		writeError(w, 503, "configuration export unavailable")
		return
	}
	result, err := h.service.Export(ctx, proof.hash, userID, nodeID)
	if err != nil {
		writeWireGuardExportFailure(w, err)
		return
	}
	if ctx.Err() != nil {
		writeError(w, 503, "configuration export unavailable")
		return
	}

	profiles := make([]struct {
		Filename  string `json:"filename"`
		Content   string `json:"content"`
		QRPayload string `json:"qr_payload"`
	}, len(result.Profiles))
	for i, profile := range result.Profiles {
		profiles[i].Filename = profile.Filename
		profiles[i].Content = profile.Content
		profiles[i].QRPayload = profile.QRPayload
	}
	writeJSON(w, 200, struct {
		Username  string `json:"username"`
		NodeID    int64  `json:"node_id"`
		Filename  string `json:"filename"`
		Content   string `json:"content"`
		QRPayload string `json:"qr_payload"`
		Profiles  any    `json:"profiles"`
	}{result.Username, result.NodeID, result.Filename, result.Content, result.QRPayload, profiles})
}

func writeWireGuardExportFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wgservice.ErrUnauthorized):
		writeError(w, 401, "authentication required")
	case errors.Is(err, wgservice.ErrForbidden):
		writeError(w, 403, "role is not permitted")
	case errors.Is(err, wgservice.ErrNotFound):
		writeError(w, 404, "user or node not found")
	case errors.Is(err, wgservice.ErrNotReady):
		writeError(w, 409, "configuration has not been applied")
	case errors.Is(err, wgservice.ErrConflict):
		writeError(w, 409, "configuration changed; retry the read")
	case errors.Is(err, wgservice.ErrInvalid):
		writeError(w, 400, "invalid export request")
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "configuration export unavailable")
	}
}
