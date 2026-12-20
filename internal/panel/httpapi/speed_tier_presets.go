package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

const speedTierPresetsPrefix = "/api/v1/settings/speed-tier-presets"

type speedTierPresetsHandler struct {
	service *wgservice.Service
	origin  string
}

func NewSpeedTierPresetsHandler(service *wgservice.Service, origin string) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if service == nil || err != nil {
		return nil, ErrInvalid
	}
	return &speedTierPresetsHandler{service: service, origin: canonical}, nil
}

func (h *speedTierPresetsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == speedTierPresetsPrefix {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeError(w, 405, "method not allowed")
			return
		}
	} else if strings.HasPrefix(r.URL.Path, speedTierPresetsPrefix+"/") {
		if r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
			w.Header().Set("Allow", "PUT, PATCH, DELETE")
			writeError(w, 405, "method not allowed")
			return
		}
	} else {
		writeError(w, 404, "not found")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	scope := "settings.read"
	mutating := r.Method != http.MethodGet
	if mutating {
		scope = "settings.write"
	}
	proof, ok := serviceProof(w, r, h.origin, scope, mutating)
	if !ok {
		return
	}
	defer clear(proof.raw[:])

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if r.URL.Path == speedTierPresetsPrefix {
		if r.Method == http.MethodGet {
			items, err := h.service.ListSpeedTierPresets(ctx, proof.hash)
			if err != nil {
				writeWGUsersFailure(w, err)
				return
			}
			writeJSON(w, 200, map[string]any{"items": items})
			return
		}
		var in wgservice.SpeedTierPresetInput
		if err := decodePresetInput(w, r, &in); err != nil {
			writeError(w, 400, "invalid speed tier preset")
			return
		}
		item, err := h.service.CreateSpeedTierPreset(ctx, proof.hash, in)
		if err != nil {
			writePresetFailure(w, err)
			return
		}
		writeJSON(w, 201, item)
		return
	}

	tail := strings.TrimPrefix(r.URL.Path, speedTierPresetsPrefix+"/")
	if strings.Contains(tail, "/") || tail == "" {
		writeError(w, 404, "not found")
		return
	}
	id, err := strconv.ParseInt(tail, 10, 64)
	if err != nil || id < 1 {
		writeError(w, 400, "invalid preset id")
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.service.DeleteSpeedTierPreset(ctx, proof.hash, id); err != nil {
			writePresetFailure(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": true})
		return
	}
	var in wgservice.SpeedTierPresetInput
	if err := decodePresetInput(w, r, &in); err != nil {
		writeError(w, 400, "invalid speed tier preset")
		return
	}
	item, err := h.service.UpdateSpeedTierPreset(ctx, proof.hash, id, in)
	if err != nil {
		writePresetFailure(w, err)
		return
	}
	writeJSON(w, 200, item)
}

func decodePresetInput(w http.ResponseWriter, r *http.Request, dst *wgservice.SpeedTierPresetInput) error {
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writePresetFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wgservice.ErrInvalid):
		writeError(w, 400, "invalid speed tier preset")
	case errors.Is(err, wgservice.ErrConflict):
		writeError(w, 409, "preset name already exists")
	case errors.Is(err, wgservice.ErrNotFound):
		writeError(w, 404, "preset not found")
	default:
		writeWGUsersFailure(w, err)
	}
}
