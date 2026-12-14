package httpapi

import (
	"net/http"

	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/wgservice"
)

func ExpiringOpenVPN(service *wgservice.Service, ids *identity.Store, origin string, w http.ResponseWriter, r *http.Request) {
	if !transportPermitted(r, origin) {
		writeError(w, 400, "unexpected request")
		return
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return
	}
	defer clear(access.proof.raw[:])
	if access.keyID != 0 {
		if !access.allow("settings.read") {
			writeError(w, 403, "insufficient scope")
			return
		}
	} else {
		if ids == nil {
			writeError(w, 401, "authentication required")
			return
		}
		admin, err := ids.Authenticate(r.Context(), access.proof.hash)
		if err != nil {
			writeError(w, 401, "authentication required")
			return
		}
		if !apikey.RoleAllows(admin.Role, "settings.read") {
			writeError(w, 403, "insufficient scope")
			return
		}
	}
	if service == nil {
		writeError(w, 503, "openvpn unavailable")
		return
	}
	items, err := service.ExpiringOpenVPN(r.Context())
	if err != nil {
		writeError(w, 503, "openvpn unavailable")
		return
	}
	expiring := make([]map[string]any, 0, len(items))
	for _, item := range items {
		expiring = append(expiring, map[string]any{"username": item.Username, "days_remaining": item.Days})
	}
	writeJSON(w, 200, map[string]any{"renew_within_days": 90, "certificate_days": 730, "expiring": expiring})
}
