package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/speedtier"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/resellersvc"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
)

var PanelHTTPSLocked func() bool

var ResellerNodes func(context.Context, int64) ([]any, error)

type resellerHandler struct {
	store     *resellersvc.Store
	users     *wgservice.Service
	ids       *identity.Store
	origin    string
	panelLink func(int64, string, string, int) string
}

func NewResellersHandler(store *resellersvc.Store, users *wgservice.Service, ids *identity.Store, origin string) (http.Handler, error) {
	if store == nil || users == nil || ids == nil {
		return nil, ErrInvalid
	}
	canonical, err := canonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	return &resellerHandler{store: store, users: users, ids: ids, origin: canonical}, nil
}

func SetResellerPanelLink(handler http.Handler, link func(int64, string, string, int) string) {
	if h, ok := handler.(*resellerHandler); ok {
		h.panelLink = link
	}
}

func (h *resellerHandler) withPanelLink(item resellersvc.Item) resellersvc.Item {
	if h.panelLink != nil && item.PanelPort != nil {
		item.PanelLoginURL = h.panelLink(item.ID, item.PanelHost, item.PanelPath, *item.PanelPort)
	}
	return item
}

func (h *resellerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	path := strings.Trim(r.URL.Path, "/")
	parts := strings.Split(path, "/")
	if len(parts) < 3 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "resellers" {
		writeError(w, 404, "not found")
		return
	}
	rest := parts[3:]
	if len(rest) == 1 && rest[0] == "me" && r.Method == http.MethodGet {
		h.self(w, r)
		return
	}
	if len(rest) == 2 && rest[0] == "me" && rest[1] == "nodes" && r.Method == http.MethodGet {
		h.selfNodes(w, r)
		return
	}
	if len(rest) >= 2 && rest[0] == "me" && (rest[1] == "panel-appearance" || rest[1] == "sub-appearance") {
		h.selfAppearance(w, r, rest[1:])
		return
	}
	if len(rest) == 1 && rest[0] == "https-status" && r.Method == http.MethodGet {
		if _, _, ok := h.admin(w, r); !ok {
			return
		}
		locked := false
		if PanelHTTPSLocked != nil {
			locked = PanelHTTPSLocked()
		}
		writeJSON(w, 200, map[string]bool{"panel_https_locked": locked})
		return
	}
	if len(rest) == 2 && rest[0] == "delete-jobs" && r.Method == http.MethodGet {
		if _, _, ok := h.admin(w, r); !ok {
			return
		}
		job, err := h.store.Job(r.Context(), rest[1])
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, job)
		return
	}
	if len(rest) == 0 && r.Method == http.MethodGet {
		if _, _, ok := h.admin(w, r); !ok {
			return
		}
		items, err := h.store.List(r.Context())
		if err != nil {
			writeResellerError(w, err)
			return
		}
		for i := range items {
			items[i] = h.withPanelLink(items[i])
		}
		writeJSON(w, 200, items)
		return
	}
	if len(rest) == 0 && r.Method == http.MethodPost {
		if _, _, ok := h.admin(w, r); !ok {
			return
		}
		rec, secret, certs, ok := h.readRecord(w, r, false)
		if !ok {
			return
		}
		hash, err := resellersvc.HashPassword(r.Context(), secret)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		rec.PanelCert, rec.SubCert = certs[0], certs[1]
		item, err := h.store.Create(r.Context(), hash, rec)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 201, h.withPanelLink(item))
		return
	}
	if len(rest) == 1 && r.Method == http.MethodPatch {
		id, ok := resellerID(rest[0])
		if !ok {
			writeError(w, 404, "not found")
			return
		}
		_, token, ok := h.admin(w, r)
		if !ok {
			return
		}
		rec, secret, certs, ok := h.readRecord(w, r, true)
		if !ok {
			return
		}
		if secret != "" {
			hashed, err := resellersvc.HashPassword(r.Context(), secret)
			if err != nil {
				writeResellerError(w, err)
				return
			}
			secret = hashed
		}
		rec.PanelCert, rec.SubCert = certs[0], certs[1]
		item, err := h.store.Update(r.Context(), id, secret, rec)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		if rec.TouchSpeed && item.Speed != nil && *item.Speed > 0 {
			if err = h.clampSpeed(r.Context(), token, id, *item.Speed); err != nil {
				writeResellerError(w, err)
				return
			}
			item, err = h.store.Get(r.Context(), id)
			if err != nil {
				writeResellerError(w, err)
				return
			}
		}
		if rec.TouchTieredSpeed || rec.TouchSpeed || rec.ClearSpeed {
			if err = h.users.ReconcileResellerUsersTieredSpeed(r.Context(), id); err != nil {
				writeResellerError(w, err)
				return
			}
		}
		writeJSON(w, 200, h.withPanelLink(item))
		return
	}
	if len(rest) == 2 && rest[1] == "reset-traffic-pool" && r.Method == http.MethodPost {
		id, ok := resellerID(rest[0])
		if !ok {
			writeError(w, 404, "not found")
			return
		}
		if _, _, ok := h.admin(w, r); !ok {
			return
		}
		if err := h.store.Reset(r.Context(), id); err != nil {
			writeResellerError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(rest) == 1 && r.Method == http.MethodDelete {
		id, ok := resellerID(rest[0])
		if !ok {
			writeError(w, 404, "not found")
			return
		}
		_, token, ok := h.admin(w, r)
		if !ok {
			return
		}
		h.remove(w, r, token, id)
		return
	}
	writeError(w, 404, "not found")
}

func (h *resellerHandler) resellerSession(w http.ResponseWriter, r *http.Request) (identity.Admin, bool) {
	if rejectSessionOnlyKey(w, r) {
		return identity.Admin{}, false
	}
	proof, err := parseAuthToken(r)
	defer clear(proof.raw[:])
	if err != nil {
		writeError(w, 401, "authentication required")
		return identity.Admin{}, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && (!allowedOrigin(r, h.origin, proof.cookie) || proof.cookie && !validCSRF(r, proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return identity.Admin{}, false
	}
	admin, err := h.ids.Authenticate(r.Context(), proof.hash)
	if err != nil || admin.Role != "reseller" {
		writeError(w, 404, "not found")
		return identity.Admin{}, false
	}
	return admin, true
}

func (h *resellerHandler) selfAppearance(w http.ResponseWriter, r *http.Request, rest []string) {
	admin, ok := h.resellerSession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	switch {
	case len(rest) == 1 && rest[0] == "panel-appearance" && r.Method == http.MethodGet:
		view, err := h.store.PanelTheme(ctx, admin.ID)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 2 && rest[0] == "panel-appearance" && rest[1] == "theme" && r.Method == http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			writeError(w, 400, "invalid reseller request")
			return
		}
		view, err := h.store.SavePanelTheme(ctx, admin.ID, body)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 3 && rest[0] == "panel-appearance" && rest[1] == "theme" && rest[2] == "reset" && r.Method == http.MethodPost:
		view, err := h.store.ResetPanelTheme(ctx, admin.ID)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 1 && rest[0] == "sub-appearance" && r.Method == http.MethodGet:
		view, err := h.store.SubAppearance(ctx, admin.ID)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "inherit" && r.Method == http.MethodPut:
		var body struct {
			Inherit bool `json:"inherit"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			writeError(w, 400, "invalid reseller request")
			return
		}
		view, err := h.store.SetSubInherit(ctx, admin.ID, body.Inherit)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "app-visibility" && r.Method == http.MethodPut:
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			writeError(w, 400, "invalid reseller request")
			return
		}
		view, err := h.store.SaveSubAppVisibility(ctx, admin.ID, raw)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "theme" && r.Method == http.MethodPut:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			writeError(w, 400, "invalid reseller request")
			return
		}
		view, err := h.store.SaveSubTheme(ctx, admin.ID, raw)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "theme" && rest[2] == "reset" && r.Method == http.MethodPost:
		view, err := h.store.ResetSubTheme(ctx, admin.ID)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 2 && rest[0] == "sub-appearance" && rest[1] == "brand" && r.Method == http.MethodPut:
		var body struct {
			Name    string `json:"name"`
			Welcome string `json:"welcome_text"`
			Support string `json:"support_contact"`
			Channel string `json:"channel_url"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			writeError(w, 400, "invalid reseller request")
			return
		}
		view, err := h.store.SaveSubBrand(ctx, admin.ID, body.Name, body.Welcome, body.Support, body.Channel)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "brand" && rest[2] == "logo" && r.Method == http.MethodGet:
		logo, err := h.store.SubLogo(ctx, admin.ID)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(logo)
	case len(rest) == 3 && rest[0] == "sub-appearance" && rest[1] == "brand" && rest[2] == "logo" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		var logo []byte
		if r.Method == http.MethodPost {
			var readErr error
			logo, readErr = readCappedImage(r)
			if readErr != nil {
				writeError(w, 400, "invalid reseller request")
				return
			}
		}
		view, err := h.store.SaveSubLogo(ctx, admin.ID, logo)
		if err != nil {
			writeResellerError(w, err)
			return
		}
		writeJSON(w, 200, view)
	default:
		writeError(w, 404, "not found")
	}
}

func (h *resellerHandler) selfNodes(w http.ResponseWriter, r *http.Request) {
	if rejectSessionOnlyKey(w, r) {
		return
	}
	proof, err := parseAuthToken(r)
	defer clear(proof.raw[:])
	if err != nil {
		writeError(w, 401, "authentication required")
		return
	}
	admin, err := h.ids.Authenticate(r.Context(), proof.hash)
	if err != nil || admin.Role != "reseller" {
		writeError(w, 404, "not found")
		return
	}
	if ResellerNodes == nil {
		writeError(w, 503, "nodes unavailable")
		return
	}
	items, err := ResellerNodes(r.Context(), admin.ID)
	if err != nil {
		writeError(w, 503, "nodes unavailable")
		return
	}
	writeJSON(w, 200, items)
}

func (h *resellerHandler) self(w http.ResponseWriter, r *http.Request) {
	if rejectSessionOnlyKey(w, r) {
		return
	}
	proof, err := parseAuthToken(r)
	defer clear(proof.raw[:])
	if err != nil {
		writeError(w, 401, "authentication required")
		return
	}
	admin, err := h.ids.Authenticate(r.Context(), proof.hash)
	if err != nil || admin.Role != "reseller" {
		writeError(w, 404, "not found")
		return
	}
	item, err := h.store.Get(r.Context(), admin.ID)
	if err != nil {
		writeResellerError(w, err)
		return
	}
	writeJSON(w, 200, h.withPanelLink(item))
}

func (h *resellerHandler) admin(w http.ResponseWriter, r *http.Request) (identity.Admin, [32]byte, bool) {
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return identity.Admin{}, [32]byte{}, false
	}
	defer clear(access.proof.raw[:])
	if access.keyID != 0 {
		if r.Method != http.MethodGet && !allowedOrigin(r, h.origin, false) {
			writeError(w, 403, "origin or CSRF rejected")
			return identity.Admin{}, [32]byte{}, false
		}
		if !access.allow("resellers.manage") {
			writeError(w, 403, "insufficient scope")
			return identity.Admin{}, [32]byte{}, false
		}
		carried := access.carry(r, "resellers.manage")
		*r = *carried
		return access.admin, [32]byte{}, true
	}
	if r.Method != http.MethodGet && (!allowedOrigin(r, h.origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return identity.Admin{}, [32]byte{}, false
	}
	admin, err := h.ids.Authenticate(r.Context(), access.proof.hash)
	if err != nil {
		writeError(w, 401, "authentication required")
		return identity.Admin{}, [32]byte{}, false
	}
	if admin.Role != "admin" {
		writeError(w, 403, "admin required")
		return identity.Admin{}, [32]byte{}, false
	}
	return admin, access.proof.hash, true
}

func (h *resellerHandler) readRecord(w http.ResponseWriter, r *http.Request, update bool) (resellersvc.Record, string, [2]*string, bool) {
	var raw map[string]json.RawMessage
	if !decode(w, r, &raw, 65536) {
		return resellersvc.Record{}, "", [2]*string{}, false
	}
	rec := resellersvc.Record{}
	secret := ""
	invalidField := false
	readField := func(raw json.RawMessage, dest any) {
		if len(raw) != 0 && json.Unmarshal(raw, dest) != nil {
			invalidField = true
		}
	}
	if update {
		if value, ok := raw["new_password"]; ok {
			readField(value, &secret)
		}
	} else {
		readField(raw["username"], &rec.Username)
		readField(raw["password"], &secret)
		rec.Password = secret
	}
	if value, ok := raw["max_users"]; ok {
		rec.TouchMax = true
		readField(value, &rec.MaxUsers)
	}
	if value, ok := raw["traffic_pool_bytes"]; ok {
		rec.TouchPool = true
		readField(value, &rec.Pool)
	}
	if value, ok := raw["clear_traffic_pool"]; ok {
		readField(value, &rec.ClearPool)
	}
	if value, ok := raw["cap_allocation"]; ok {
		rec.TouchCap = true
		readField(value, &rec.Cap)
	}
	if value, ok := raw["expires_at"]; ok {
		rec.TouchExpires = true
		readField(value, &rec.Expires)
	}
	if value, ok := raw["clear_expires_at"]; ok {
		readField(value, &rec.ClearExpires)
	}
	if value, ok := raw["speed_limit_kbps"]; ok {
		rec.TouchSpeed = true
		readField(value, &rec.Speed)
	}
	if value, ok := raw["clear_speed_limit"]; ok {
		readField(value, &rec.ClearSpeed)
	}
	if value, ok := raw["allow_tiered_speed"]; ok {
		rec.TouchAllowTieredSpeed = true
		readField(value, &rec.AllowTieredSpeed)
	}
	if value, ok := raw["tiered_speed"]; ok {
		rec.TouchTieredSpeed = true
		var cfg speedtier.Config
		readField(value, &cfg)
		rec.TieredSpeed = &cfg
	}
	if value, ok := raw["allowed_protocols"]; ok {
		readField(value, &rec.Protocols)
	}
	if value, ok := raw["allowed_node_ids"]; ok {
		readField(value, &rec.Nodes)
	}
	if value, ok := raw["note"]; ok {
		rec.TouchNote = true
		readField(value, &rec.Note)
	}
	if value, ok := raw["is_active"]; ok {
		readField(value, &rec.Active)
	}
	if value, ok := raw["panel_domain"]; ok {
		rec.TouchDomain = true
		readField(value, &rec.PanelDomain)
	}
	if value, ok := raw["panel_path_prefix"]; ok {
		rec.TouchPanel = true
		readField(value, &rec.PanelPath)
	}
	if value, ok := raw["panel_port"]; ok {
		readField(value, &rec.PanelPort)
	}
	if value, ok := raw["clear_panel_port"]; ok {
		readField(value, &rec.ClearPanel)
	}
	if value, ok := raw["sub_domain"]; ok {
		rec.TouchSubHost = true
		readField(value, &rec.SubDomain)
	}
	if value, ok := raw["sub_path_prefix"]; ok {
		rec.TouchSubPath = true
		readField(value, &rec.SubPath)
	}
	if value, ok := raw["sub_port"]; ok {
		readField(value, &rec.SubPort)
	}
	if value, ok := raw["clear_sub_port"]; ok {
		readField(value, &rec.ClearSub)
	}
	var certs [2]*string
	if value, ok := raw["panel_certificate"]; ok {
		var text string
		readField(value, &text)
		cert, err := certificate(text)
		if err != nil {
			writeResellerError(w, err)
			return rec, "", certs, false
		}
		certs[0] = cert
	}
	if value, ok := raw["sub_certificate"]; ok {
		var text string
		readField(value, &text)
		cert, err := certificate(text)
		if err != nil {
			writeResellerError(w, err)
			return rec, "", certs, false
		}
		certs[1] = cert
	}
	if invalidField {
		writeError(w, 400, "invalid reseller request fields")
		return resellersvc.Record{}, "", [2]*string{}, false
	}
	return rec, secret, certs, true
}

func certificate(text string) (*string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	if len(text) > 20000 || strings.Contains(text, "PRIVATE KEY") || !strings.Contains(text, "BEGIN CERTIFICATE") {
		return nil, resellersvc.ErrInvalid
	}
	return &text, nil
}

func (h *resellerHandler) remove(w http.ResponseWriter, r *http.Request, token [32]byte, id int64) {
	users, username, err := h.store.Users(r.Context(), id)
	if err != nil {
		writeResellerError(w, err)
		return
	}
	processed, failed := int64(0), int64(0)
	message := ""
	for _, user := range users {
		if _, err = h.users.Delete(r.Context(), token, newOperation(), user[0], user[1]); err != nil {
			failed++
			message = "reseller delete stopped"
			break
		}
		processed++
	}
	status := "completed"
	if failed == 0 {
		if err = h.store.FinishDelete(r.Context(), id); err != nil {
			failed = 1
			status = "failed"
			message = "reseller delete stopped"
		}
		_ = h.store.Refresh(r.Context())
	} else {
		status = "failed"
	}
	now := time.Now().UTC()
	job := resellersvc.Job{ID: newOperation(), Reseller: id, Username: username, Status: status, Target: int64(len(users)), Processed: processed, Failed: failed, Created: now, Completed: &now}
	if message != "" {
		job.Error = &message
	}
	if err = h.store.SaveJob(r.Context(), job); err != nil {
		writeResellerError(w, err)
		return
	}
	writeJSON(w, 202, map[string]any{"job_id": job.ID, "status": job.Status, "target_count": job.Target})
}

func resellerID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	return id, err == nil && id > 0
}

func (h *resellerHandler) clampSpeed(ctx context.Context, token [32]byte, id, cap int64) error {
	rows, _, err := h.store.Users(ctx, id)
	if err != nil {
		return err
	}
	speed := cap
	for _, row := range rows {
		account, err := h.users.Get(ctx, token, row[0])
		if err != nil {
			return err
		}
		if account.Deleted {
			continue
		}
		if account.Policy.SpeedKbps != nil && *account.Policy.SpeedKbps > 0 && *account.Policy.SpeedKbps <= cap {
			continue
		}
		revision := account.Revision
		var last error
		for attempt := 0; attempt < 3; attempt++ {
			_, last = h.users.Change(ctx, token, newOperation(), account.ID, revision, wgservice.ChangeInput{
				Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}},
			})
			if last == nil {
				break
			}
			if !errors.Is(last, wgservice.ErrConflict) {
				return last
			}
			fresh, freshErr := h.users.Get(ctx, token, account.ID)
			if freshErr != nil {
				return freshErr
			}
			revision = fresh.Revision
		}
		if last != nil {
			return last
		}
	}
	return nil
}

func newOperation() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	raw := hex.EncodeToString(b[:])
	return raw[0:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
}

func readCappedImage(r *http.Request) ([]byte, error) {
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		return nil, err
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) < 32 || len(data) > 4<<20 || !logoImage(data) {
		return nil, errors.New("invalid image")
	}
	return data, nil
}

func logoImage(data []byte) bool {
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return true
	}
	if len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n" {
		return true
	}
	return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
}

func writeResellerError(w http.ResponseWriter, err error) {
	var port resellersvc.PortError
	switch {
	case errors.As(err, &port):
		writeError(w, 409, port.Error())
	case errors.Is(err, resellersvc.ErrCapRequires), errors.Is(err, resellersvc.ErrCapUnlimited), errors.Is(err, resellersvc.ErrCapPool):
		writeError(w, 400, err.Error())
	case errors.Is(err, resellersvc.ErrInvalid):
		writeError(w, 400, "invalid reseller request")
	case errors.Is(err, resellersvc.ErrAbsent):
		writeError(w, 404, "reseller not found")
	case errors.Is(err, resellersvc.ErrExists):
		writeError(w, 409, "username already taken")
	case errors.Is(err, resellersvc.ErrLimit), errors.Is(err, wgservice.ErrResellerLimit):
		writeError(w, 409, "reseller limit reached")
	case errors.Is(err, wgservice.ErrConflict):
		writeError(w, 409, "reseller request conflict")
	default:
		writeError(w, 503, "resellers unavailable")
	}
}
