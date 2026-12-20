package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/protocolsettings"
)

var LookupRestoreOperation func(context.Context, string) (string, bool)

type panelSettingsHandler struct {
	store  *panelsettings.Store
	ids    *identity.Store
	origin string
	allow  func(*http.Request, bool) bool
}

func NewPanelSettingsHandler(store *panelsettings.Store, ids *identity.Store, origin string) (http.Handler, error) {
	if store == nil || ids == nil {
		return nil, ErrInvalid
	}
	canonical, err := canonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	return &panelSettingsHandler{store: store, ids: ids, origin: canonical}, nil
}

func (h *panelSettingsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	path := strings.Trim(r.URL.Path, "/")
	parts := strings.Split(path, "/")
	if len(parts) < 4 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "settings" {
		writeError(w, 404, "not found")
		return
	}
	if parts[3] == "protocols" {
		h.protocols(w, r, parts[4:])
		return
	}
	if parts[3] != "panel" {
		writeError(w, 404, "not found")
		return
	}
	rest := parts[4:]
	if len(rest) == 1 && rest[0] == "public" && r.Method == http.MethodGet {
		v := h.store.Read()
		payload := map[string]any{
			"path_prefix": v.PathPrefix, "default_locale": v.Locale,
			"display_calendar": v.Calendar, "display_timezone": v.Timezone,
			"theme": h.store.Theme(),
		}
		if opID := r.URL.Query().Get("restore_operation_id"); validRestoreOpID(opID) && LookupRestoreOperation != nil {
			if status, ok := LookupRestoreOperation(r.Context(), opID); ok {
				payload["restore_operation"] = map[string]string{
					"operation_id": opID,
					"status":       status,
				}
			}
		}
		writeJSON(w, 200, payload)
		return
	}
	if len(rest) == 2 && rest[0] == "subscription" && rest[1] == "public" && r.Method == http.MethodGet {
		v := h.store.Read()
		writeJSON(w, 200, map[string]any{
			"path_prefix": v.SubPath, "ui_port": v.SubPort, "default_locale": v.Locale,
			"display_calendar": v.Calendar, "display_timezone": v.Timezone,
		})
		return
	}
	scope := "settings.read"
	if r.Method != http.MethodGet {
		scope = "settings.write"
	}
	if !h.authorized(w, r, scope, r.Method != http.MethodGet) {
		return
	}
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, 200, h.view())
	case len(rest) == 0 && r.Method == http.MethodPatch:
		h.patchPath(w, r)
	case len(rest) == 1 && rest[0] == "locale" && r.Method == http.MethodPatch:
		h.patchLocale(w, r)
	case len(rest) == 1 && rest[0] == "display-time" && r.Method == http.MethodPatch:
		h.patchDisplay(w, r)
	case len(rest) == 1 && rest[0] == "server-address" && r.Method == http.MethodPatch:
		h.patchAddress(w, r)
	case len(rest) == 1 && rest[0] == "port" && r.Method == http.MethodPatch:
		h.patchPort(w, r)
	case len(rest) == 2 && rest[0] == "port" && rest[1] == "commit" && r.Method == http.MethodPost:
		h.commitPort(w, r)
	case len(rest) == 1 && rest[0] == "subscription" && r.Method == http.MethodPatch:
		h.patchSubscription(w, r)
	case len(rest) == 2 && rest[0] == "subscription" && rest[1] == "port" && r.Method == http.MethodPatch:
		h.patchSubscription(w, r)
	case len(rest) == 2 && rest[0] == "subscription" && rest[1] == "path" && r.Method == http.MethodPatch:
		h.patchSubscription(w, r)
	case len(rest) == 1 && rest[0] == "sub-appearance" && r.Method == http.MethodGet:
		writeJSON(w, 200, h.store.Appearance())
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "inherit" && r.Method == http.MethodPut:
		h.putInherit(w, r)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "brand" && r.Method == http.MethodPut:
		h.putBrand(w, r)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "apps" && r.Method == http.MethodPut:
		h.putApps(w, r)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "theme" && r.Method == http.MethodPut:
		h.putSubTheme(w, r)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "theme" && rest[2] == "reset" && r.Method == http.MethodPost:
		view, err := h.store.ResetSubTheme()
		if err != nil {
			writeSettingsErr(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "brand" && rest[2] == "logo" && r.Method == http.MethodGet:
		h.getLogo(w, r)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "brand" && rest[2] == "logo" && r.Method == http.MethodPost:
		h.postLogo(w, r)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "brand" && rest[2] == "logo" && r.Method == http.MethodDelete:
		writeJSON(w, 200, h.store.ClearLogo())
	case len(rest) >= 1 && rest[0] == "ssl":
		h.ssl(w, r, rest[1:])
	case len(rest) == 1 && rest[0] == "telegram" && r.Method == http.MethodGet:
		writeJSON(w, 200, h.store.Telegram())
	case len(rest) == 1 && rest[0] == "telegram" && r.Method == http.MethodPatch:
		h.patchTelegram(w, r)
	case len(rest) == 2 && rest[0] == "telegram" && rest[1] == "test" && r.Method == http.MethodPost:
		if err := h.store.TestTelegram(); err != nil {
			writeSettingsErr(w, err)
			return
		}
		w.WriteHeader(204)
	case len(rest) == 1 && rest[0] == "theme" && r.Method == http.MethodPut:
		h.putTheme(w, r)
	case len(rest) == 2 && rest[0] == "theme" && rest[1] == "reset" && r.Method == http.MethodPost:
		view, err := h.store.ResetTheme()
		if err != nil {
			writeSettingsErr(w, err)
			return
		}
		writeJSON(w, 200, view)
	default:
		writeError(w, 404, "not found")
	}
}

func (h *panelSettingsHandler) ssl(w http.ResponseWriter, r *http.Request, rest []string) {
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, 200, h.store.SSL())
	case len(rest) == 0 && r.Method == http.MethodPost:
		h.issueSSL(w, r, "")
	case len(rest) == 1 && (rest[0] == "panel" || rest[0] == "subscription") && r.Method == http.MethodPut:
		h.issueSSL(w, r, rest[0])
	case len(rest) == 1 && (rest[0] == "panel" || rest[0] == "subscription") && r.Method == http.MethodDelete:
		view, err := h.store.DisableSSLSurface(rest[0])
		if err != nil {
			writeSettingsErr(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 2 && rest[0] == "bindings" && r.Method == http.MethodDelete:
		id, err := strconv.ParseInt(rest[1], 10, 64)
		if err != nil || id < 1 {
			writeError(w, 404, "not found")
			return
		}
		view, err := h.store.DisableSSL(id)
		if err != nil {
			writeSettingsErr(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 3 && rest[0] == "bindings" && rest[2] == "primary" && r.Method == http.MethodPost:
		id, err := strconv.ParseInt(rest[1], 10, 64)
		if err != nil || id < 1 {
			writeError(w, 404, "not found")
			return
		}
		view, err := h.store.PrimarySSL(id)
		if err != nil {
			writeSettingsErr(w, err)
			return
		}
		writeJSON(w, 200, view)
	default:
		writeError(w, 404, "not found")
	}
}

func (h *panelSettingsHandler) issueSSL(w http.ResponseWriter, r *http.Request, surface string) {
	var body struct {
		Hostname        string  `json:"hostname"`
		Surface         string  `json:"surface"`
		ResellerID      int64   `json:"reseller_id"`
		Mode            string  `json:"mode"`
		Email           *string `json:"acme_email"`
		CertificatePath string  `json:"certificate_path"`
		PrivateKeyPath  string  `json:"private_key_path"`
	}
	if !decodeSettingsN(w, r, &body, 65536) {
		return
	}
	if surface != "" {
		body.Surface = surface
	}
	if strings.EqualFold(strings.TrimSpace(body.Mode), "manual") {
		if _, isKey := apiKeyMaterial(r); isKey {
			writeError(w, 403, "manual certificate import requires an administrator session")
			return
		}
	}
	view, err := h.store.IssueSSL(panelsettings.SSLIssue{
		Hostname: body.Hostname, Surface: body.Surface, ResellerID: body.ResellerID,
		Mode: body.Mode, Email: body.Email, CertificatePath: body.CertificatePath, PrivateKeyPath: body.PrivateKeyPath,
	})
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) protocols(w http.ResponseWriter, r *http.Request, rest []string) {
	scope := "settings.read"
	if r.Method != http.MethodGet {
		scope = "protocols.config"
	}
	if !h.authorized(w, r, scope, r.Method != http.MethodGet) {
		return
	}
	statusOnly := r.URL.Query().Get("status_only") == "true"
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"protocols": protocolsettings.Panel(false)})
	case len(rest) == 1 && r.Method == http.MethodGet:
		view, err := protocolsettings.PanelOne(rest[0], statusOnly)
		if err != nil {
			writeProtocolErr(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 3 && rest[0] == "l2tp" && rest[1] == "rotations" && r.Method == http.MethodGet:
		if rest[2] != "current" {
			writeError(w, 404, "rotation not found")
			return
		}
		writeJSON(w, 200, protocolsettings.CurrentPSK())
	case len(rest) == 1 && r.Method == http.MethodPatch:
		var body protocolsettings.Quick
		if !decodeSettingsN(w, r, &body, 8192) {
			return
		}
		result, err := protocolsettings.PanelQuick(rest[0], body)
		if err != nil {
			writeProtocolErr(w, err)
			return
		}
		writeJSON(w, 200, result)
	case len(rest) == 2 && rest[1] == "config" && r.Method == http.MethodPut:
		var body protocolsettings.ConfigText
		if !decodeSettingsN(w, r, &body, 520000) {
			return
		}
		result, err := protocolsettings.PanelSave(rest[0], body)
		if err != nil {
			writeProtocolErr(w, err)
			return
		}
		writeJSON(w, 200, result)
	default:
		writeError(w, 404, "not found")
	}
}

func HandleServiceRestart(handler http.Handler, w http.ResponseWriter, r *http.Request) {
	settings, ok := handler.(*panelSettingsHandler)
	if !ok || r.Method != http.MethodPost {
		writeError(w, 404, "not found")
		return
	}
	if !settings.authorized(w, r, "nodes.restart", true) {
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/system/services/"), "/restart")
	switch id {
	case "panel", "local-node", "postgresql", "network":
		unit, err := protocolsettings.RestartCore(id)
		if err != nil || unit == "" {
			writeJSON(w, 200, map[string]any{
				"service_id": id, "unit": unit, "status": "active",
				"message": "restart could not be queued", "ok": false, "log_tail": []string{},
			})
			return
		}
		settings.noteTarget(r, "service.restart", "service", id)
		writeJSON(w, 200, map[string]any{
			"service_id": id, "unit": unit, "status": "activating",
			"message": "restarting", "ok": true, "log_tail": []string{},
		})
	case "openvpn", "wireguard", "anyconnect", "l2tp":
		result, err := protocolsettings.Restart(id)
		if err != nil {
			detail := "restart could not be queued"
			var failure protocolsettings.Error
			if errors.As(err, &failure) && failure.Detail != "" {
				detail = failure.Detail
			}
			writeJSON(w, 200, map[string]any{
				"service_id": id, "unit": "apadana-local-node", "status": "active",
				"message": detail, "ok": false, "log_tail": []string{},
			})
			return
		}
		settings.noteTarget(r, "service.restart", "service", id)
		writeJSON(w, 200, map[string]any{
			"service_id": id, "unit": "apadana-local-node", "status": "activating",
			"message": result.Message, "ok": true, "log_tail": []string{},
		})
	default:
		writeError(w, 404, "unknown service")
	}
}

func writeProtocolErr(w http.ResponseWriter, err error) {
	var failure protocolsettings.Error
	if errors.As(err, &failure) && failure.Detail != "" {
		code := 400
		if errors.Is(err, protocolsettings.ErrFixed) {
			code = 409
		}
		if errors.Is(err, protocolsettings.ErrMissing) {
			code = 404
		}
		writeError(w, code, failure.Detail)
		return
	}
	writeError(w, 503, "protocol settings unavailable")
}

func (h *panelSettingsHandler) patchTelegram(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled  *bool   `json:"enabled"`
		ChatID   *string `json:"chat_id"`
		Token    *string `json:"bot_token"`
		Node     *bool   `json:"notify_node_offline"`
		Expired  *bool   `json:"notify_user_expired"`
		Login    *bool   `json:"notify_login"`
		System   *bool   `json:"notify_system"`
		Backup   *bool   `json:"backup_enabled"`
		Interval *int    `json:"backup_interval_minutes"`
	}
	if !decodeSettingsN(w, r, &body, 8192) {
		return
	}
	view, err := h.store.UpdateTelegram(panelsettings.TelegramUpdate{
		Enabled: body.Enabled, ChatID: body.ChatID, Token: body.Token, Node: body.Node,
		Expired: body.Expired, Login: body.Login, System: body.System, Backup: body.Backup, Interval: body.Interval,
	})
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) putSubTheme(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil || len(raw) == 0 {
		writeError(w, 400, "invalid settings")
		return
	}
	view, err := h.store.SetSubTheme(raw)
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) putTheme(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil || len(raw) == 0 {
		writeError(w, 400, "invalid settings")
		return
	}
	view, err := h.store.SetTheme(raw)
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) authorized(w http.ResponseWriter, r *http.Request, scope string, write bool) bool {
	if h.allow != nil {
		if !h.allow(r, write) {
			writeError(w, 403, "admin required")
			return false
		}
		return true
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return false
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return false
	}
	defer clear(access.proof.raw[:])
	if write && (!allowedOrigin(r, h.origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return false
	}
	if access.keyID != 0 {
		if !access.allow(scope) {
			writeError(w, 403, "insufficient scope")
			return false
		}
		carried := access.carry(r, scope)
		*r = *carried
		return true
	}
	admin, err := h.ids.Authenticate(r.Context(), access.proof.hash)
	if err != nil {
		writeError(w, 401, "authentication required")
		return false
	}
	if admin.Role != "admin" {
		writeError(w, 403, "admin required")
		return false
	}
	noted := r.WithContext(context.WithValue(r.Context(), rememberedAdmin{}, admin))
	*r = *noted
	return true
}

func (h *panelSettingsHandler) view() map[string]any {
	v := h.store.Read()
	effective := v.ServerAddress
	if effective == "" {
		effective = v.DetectedAddress
	}
	path := "/"
	if v.PathPrefix != "" {
		path = "/" + v.PathPrefix
	}
	subHost := v.SubAddress
	if subHost == "" {
		subHost = v.DetectedAddress
	}
	phase := "applied"
	if !v.SubReady {
		phase = "failed"
	}
	return map[string]any{
		"default_locale": v.Locale, "display_calendar": v.Calendar, "display_timezone": v.Timezone,
		"server_address": v.ServerAddress, "detected_server_address": v.DetectedAddress,
		"effective_server_address": effective, "ui_port": v.UIPort, "path_prefix": v.PathPrefix,
		"panel_url_path": path, "node_api_url": h.store.NodeOrigin(h.origin), "subscription_ui_port": v.SubPort, "subscription_path_prefix": v.SubPath,
		"subscription_url_path": "/" + v.SubPath, "subscription_server_address": v.SubAddress,
		"effective_subscription_server_address": subHost, "subscription_link_example": h.store.ExampleLink(),
		"subscription_port_apply": map[string]any{"id": "current", "target_port": v.SubPort, "phase": phase, "reason": v.SubFailure},
	}
}

func (h *panelSettingsHandler) patchSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Port    *int    `json:"subscription_ui_port"`
		Path    *string `json:"subscription_path_prefix"`
		Address *string `json:"subscription_server_address"`
	}
	if !decodeSettingsN(w, r, &body, 8192) {
		return
	}
	if _, err := h.store.SetSubscription(body.Port, body.Path, body.Address); err != nil {
		writeSettingsErr(w, err)
		return
	}
	if body.Port != nil {
		h.note(r, "settings.subscription_port.update")
	}
	if body.Path != nil {
		h.note(r, "settings.subscription_path.update")
	}
	if body.Address != nil {
		h.note(r, "settings.subscription.update")
	}
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) putInherit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Inherit bool `json:"inherit"`
	}
	if !decodeSettingsN(w, r, &body, 256) {
		return
	}
	writeJSON(w, 200, h.store.SetInherit(body.Inherit))
}

func (h *panelSettingsHandler) putBrand(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		Welcome string `json:"welcome_text"`
		Support string `json:"support_contact"`
		Channel string `json:"channel_url"`
	}
	if !decodeSettingsN(w, r, &body, 8192) {
		return
	}
	view, err := h.store.SetBrand(body.Name, body.Welcome, body.Support, body.Channel)
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) putApps(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil || len(raw) == 0 {
		writeError(w, 400, "invalid settings")
		return
	}
	view, err := h.store.SetApps(raw)
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) getLogo(w http.ResponseWriter, _ *http.Request) {
	body, _, ok := h.store.LogoBytes()
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	kind := "image/png"
	if len(body) >= 3 && body[0] == 0xff {
		kind = "image/jpeg"
	}
	w.Header().Set("Content-Type", kind)
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

func (h *panelSettingsHandler) postLogo(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(512 * 1024); err != nil {
		writeError(w, 400, "invalid settings")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, 400, "invalid settings")
		return
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, 512*1024+1))
	if err != nil {
		writeError(w, 400, "invalid settings")
		return
	}
	view, err := h.store.SetLogo(body)
	if err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (h *panelSettingsHandler) patchLocale(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Locale string `json:"locale"`
	}
	if !decodeSettings(w, r, &body) {
		return
	}
	if _, err := h.store.SetLocale(body.Locale); err != nil {
		writeSettingsErr(w, err)
		return
	}
	h.note(r, "settings.default_locale.update")
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) patchDisplay(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Calendar string `json:"display_calendar"`
		Timezone string `json:"display_timezone"`
	}
	if !decodeSettings(w, r, &body) {
		return
	}
	if _, err := h.store.SetDisplayTime(body.Calendar, body.Timezone); err != nil {
		writeSettingsErr(w, err)
		return
	}
	h.note(r, "settings.display_time.update")
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) patchAddress(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address string `json:"server_address"`
	}
	if !decodeSettings(w, r, &body) {
		return
	}
	if _, err := h.store.SetServerAddress(body.Address); err != nil {
		writeSettingsErr(w, err)
		return
	}
	h.note(r, "settings.server_address.update")
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) patchPort(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Port int `json:"ui_port"`
	}
	if !decodeSettings(w, r, &body) {
		return
	}
	if _, err := h.store.SetPort(body.Port); err != nil {
		writeSettingsErr(w, err)
		return
	}
	h.note(r, "settings.ui_port.update")
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) commitPort(w http.ResponseWriter, r *http.Request) {
	_, portText, err := net.SplitHostPort(r.Host)
	if err != nil {
		writeError(w, 400, "port is already in use")
		return
	}
	port, conv := strconv.Atoi(portText)
	if conv != nil {
		writeError(w, 400, "port is already in use")
		return
	}
	if err = h.store.CommitPort(port); err != nil {
		writeSettingsErr(w, err)
		return
	}
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) patchPath(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Prefix string `json:"path_prefix"`
	}
	if !decodeSettings(w, r, &body) {
		return
	}
	if _, err := h.store.SetPath(body.Prefix); err != nil {
		writeSettingsErr(w, err)
		return
	}
	h.note(r, "settings.path_prefix.update")
	writeJSON(w, 200, h.view())
}

func (h *panelSettingsHandler) note(r *http.Request, action string) {
	h.noteTarget(r, action, "settings", "panel")
}

func (h *panelSettingsHandler) noteTarget(r *http.Request, action, targetType, targetID string) {
	if admin, ok := remembered(r.Context()); ok {
		noteAudit(r, admin, action, targetType, targetID)
		return
	}
	proof, err := parseAuthToken(r)
	defer clear(proof.raw[:])
	if err != nil {
		return
	}
	admin, err := h.ids.Authenticate(r.Context(), proof.hash)
	if err != nil {
		return
	}
	noteAudit(r, admin, action, targetType, targetID)
}

func decodeSettings(w http.ResponseWriter, r *http.Request, dest any) bool {
	return decodeSettingsN(w, r, dest, 4096)
}

func decodeSettingsN(w http.ResponseWriter, r *http.Request, dest any, limit int64) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil || len(raw) == 0 || json.Unmarshal(raw, dest) != nil {
		writeError(w, 400, "invalid settings")
		return false
	}
	return true
}

func writeSettingsErr(w http.ResponseWriter, err error) {
	var text panelsettings.Detail
	if errors.As(err, &text) && text.Text != "" {
		code := 400
		if errors.Is(err, panelsettings.ErrFixed) {
			code = 409
		}
		writeError(w, code, text.Text)
		return
	}
	if errors.Is(err, panelsettings.ErrFixed) {
		writeError(w, 409, "installed listen address cannot be moved")
		return
	}
	if errors.Is(err, panelsettings.ErrInvalid) {
		writeError(w, 400, "invalid panel settings")
		return
	}
	writeError(w, 503, "panel settings unavailable")
}
