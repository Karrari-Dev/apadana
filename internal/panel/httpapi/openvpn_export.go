package httpapi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

type openVPNExportHandler struct {
	service *wgservice.Service
	origin  string
	slots   chan struct{}
}

func (openVPNExportHandler) String() string { return "httpapi.OpenVPNExportHandler[redacted]" }
func (openVPNExportHandler) GoString() string {
	return "httpapi.OpenVPNExportHandler[redacted]"
}
func (h openVPNExportHandler) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, h.String())
}

func NewOpenVPNExportHandler(service *wgservice.Service, origin string) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if service == nil || err != nil {
		return nil, ErrInvalid
	}
	return &openVPNExportHandler{service: service, origin: canonical, slots: make(chan struct{}, 16)}, nil
}

func (h *openVPNExportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h == nil || h.service == nil || h.slots == nil {
		writeError(w, 503, "configuration export unavailable")
		return
	}
	const prefix = "/api/v1/users/"
	const suffix = "/openvpn/config"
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
	if err != nil || len(query["node_id"]) != 1 || len(query) > 2 {
		writeError(w, 400, "invalid node selector")
		return
	}
	requestedTransport := ""
	if len(query) == 2 {
		tVals, ok := query["transport"]
		if !ok || len(tVals) != 1 {
			writeError(w, 400, "invalid transport selector")
			return
		}
		requestedTransport = strings.ToLower(strings.TrimSpace(tVals[0]))
		if requestedTransport != "udp" && requestedTransport != "tcp" {
			writeError(w, 400, "invalid transport selector")
			return
		}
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
	result, err := h.service.ExportOpenVPNTransport(ctx, proof.hash, userID, nodeID, requestedTransport)
	if err != nil {
		writeWireGuardExportFailure(w, err)
		return
	}
	if ctx.Err() != nil {
		writeError(w, 503, "configuration export unavailable")
		return
	}
	writeJSON(w, 200, struct {
		Username string `json:"username"`
		NodeID   int64  `json:"node_id"`
		Filename string `json:"filename"`
		Content  string `json:"content"`
		Password string `json:"password"`
	}{result.Username, result.NodeID, result.Filename, result.Content, result.Password})
}
