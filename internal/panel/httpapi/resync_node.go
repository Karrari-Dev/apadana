package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"apadana.local/apadana/internal/panel/wgservice"
)

func resyncPath(path string) (int64, int64, bool, int) {
	const prefix = "/api/v1/users/"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, "/resync") {
		return 0, 0, false, 0
	}
	body := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/resync")
	userText, nodeText, ok := strings.Cut(body, "/nodes/")
	if !ok || userText == "" || nodeText == "" || strings.Contains(nodeText, "/") {
		return 0, 0, true, 400
	}
	userID, userOK := exportPublicID(userText)
	nodeID, nodeOK := exportPublicID(nodeText)
	if !userOK || !nodeOK {
		return 0, 0, true, 400
	}
	return userID, nodeID, true, 0
}

func (h *wireGuardUsersHandler) serveResync(w http.ResponseWriter, r *http.Request, userID, nodeID int64) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !wgNoBody(r) {
		writeError(w, 400, "unexpected request body")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	proof, ok := serviceProof(w, r, h.origin, "users.write", true)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "users busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), wgUsersBudget(r.Method))
	defer cancel()
	result, err := h.service.ResyncNode(ctx, proof.hash, userID, nodeID)
	if err != nil {
		writeResyncFailure(w, err)
		return
	}
	h.noteUser(r, ctx, proof.hash, "user.node_resync", userID, false)
	writeJSON(w, 200, result)
}

func writeResyncFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wgservice.ErrRateLimited):
		w.Header().Set("Retry-After", "30")
		writeError(w, 429, "resync already requested; wait 30 seconds")
	case errors.Is(err, wgservice.ErrOffline):
		writeError(w, 409, "node is offline")
	default:
		writeWGUsersFailure(w, err)
	}
}
