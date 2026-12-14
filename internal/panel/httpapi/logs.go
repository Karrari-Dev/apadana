package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panellog"
	"github.com/jackc/pgx/v5/pgxpool"
)

type logsHandler struct {
	logs   *panellog.Store
	ids    *identity.Store
	origin string
}

func NewLogsHandler(pool *pgxpool.Pool, ids *identity.Store, origin string) (http.Handler, error) {
	store, err := panellog.New(pool)
	if err != nil || ids == nil {
		return nil, ErrInvalid
	}
	canonical, err := canonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	return &logsHandler{logs: store, ids: ids, origin: canonical}, nil
}

func LogsStore(h http.Handler) *panellog.Store {
	if handler, ok := h.(*logsHandler); ok {
		return handler.logs
	}
	return nil
}

func (h *logsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	kind := logRoute(r.URL.Path)
	if kind == "" {
		writeError(w, 404, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, 405, "method not allowed")
		return
	}
	if kind == "purge-audit" || kind == "purge-events" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, 405, "method not allowed")
			return
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, "unexpected request")
		return
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return
	}
	defer clear(access.proof.raw[:])
	if r.Method != http.MethodGet && (!allowedOrigin(r, h.origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw)) {
		writeError(w, 403, "origin or CSRF rejected")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var admin identity.Admin
	if access.keyID != 0 {
		if kind == "purge-audit" || kind == "purge-events" || !access.allow("logs.read") {
			writeError(w, 403, "insufficient scope")
			return
		}
		admin = access.admin
	} else {
		admin, err = h.ids.Authenticate(ctx, access.proof.hash)
		if err != nil {
			writeError(w, 401, "authentication required")
			return
		}
		if admin.Role != "admin" {
			writeError(w, 403, "admin required")
			return
		}
	}
	switch kind {
	case "audit":
		h.audit(w, r, ctx)
	case "events":
		h.events(w, r, ctx)
	case "summary":
		h.summary(w, r, ctx)
	case "purge-audit":
		h.purgeAudit(w, r, ctx, admin)
	case "purge-events":
		h.purgeEvents(w, r, ctx, admin)
	}
}

func logRoute(path string) string {
	switch path {
	case "/api/v1/audit-logs":
		return "audit"
	case "/api/v1/audit-logs/purge":
		return "purge-audit"
	case "/api/v1/panel-events":
		return "events"
	case "/api/v1/panel-events/summary":
		return "summary"
	case "/api/v1/panel-events/purge":
		return "purge-events"
	default:
		return ""
	}
}

func (h *logsHandler) audit(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	filter, ok := auditFilter(r)
	if !ok {
		writeError(w, 400, "invalid log request")
		return
	}
	rows, err := h.logs.ListAudit(ctx, filter)
	if err != nil {
		writeError(w, 503, "logs unavailable")
		return
	}
	limit := filter.Limit
	if limit < 1 {
		limit = 100
	}
	var next *int64
	if len(rows) > limit {
		rows = rows[:limit]
		id := rows[len(rows)-1].ID
		next = &id
	}
	items := make([]any, 0, len(rows))
	for _, row := range rows {
		items = append(items, auditJSON(row))
	}
	writeJSON(w, 200, map[string]any{"items": items, "next_cursor": next, "limit": limit})
}

func (h *logsHandler) events(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	filter, ok := eventFilter(r)
	if !ok {
		writeError(w, 400, "invalid log request")
		return
	}
	rows, err := h.logs.ListEvents(ctx, filter)
	if err != nil {
		writeError(w, 503, "logs unavailable")
		return
	}
	limit := filter.Limit
	if limit < 1 {
		limit = 100
	}
	var next *int64
	if len(rows) > limit {
		rows = rows[:limit]
		id := rows[len(rows)-1].ID
		next = &id
	}
	items := make([]any, 0, len(rows))
	for _, row := range rows {
		items = append(items, eventJSON(row))
	}
	writeJSON(w, 200, map[string]any{"items": items, "next_cursor": next, "limit": limit})
}

func (h *logsHandler) summary(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	if r.URL.RawQuery == "" {
		writeError(w, 400, "invalid log request")
		return
	}
	values := r.URL.Query()
	if len(values) != 1 || values.Get("hours") == "" {
		writeError(w, 400, "invalid log request")
		return
	}
	hours, err := strconv.Atoi(values.Get("hours"))
	if err != nil || hours < 1 || hours > 168 || strconv.Itoa(hours) != values.Get("hours") {
		writeError(w, 400, "invalid log request")
		return
	}
	window, errors, warns, infos, err := h.logs.Summary(ctx, hours)
	if err != nil {
		writeError(w, 503, "logs unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"window_hours": window, "error_count": errors, "warn_count": warns, "info_count": infos})
}

func (h *logsHandler) purgeAudit(w http.ResponseWriter, r *http.Request, ctx context.Context, admin identity.Admin) {
	var body struct {
		Older *int `json:"older_than_days"`
	}
	if !decodePurge(w, r, &body) {
		return
	}
	deleted, err := h.logs.PurgeAudit(ctx, body.Older)
	if err != nil {
		writeError(w, 400, "invalid log request")
		return
	}
	noteAuditMeta(r, admin, "logs.purge", "audit_logs", "", map[string]any{"older_than_days": body.Older, "deleted": deleted})
	writeJSON(w, 200, map[string]any{"deleted": deleted, "target": "audit_logs"})
}

func (h *logsHandler) purgeEvents(w http.ResponseWriter, r *http.Request, ctx context.Context, admin identity.Admin) {
	var body struct {
		Severity string `json:"severity"`
		Older    *int   `json:"older_than_days"`
	}
	if !decodePurge(w, r, &body) {
		return
	}
	deleted, err := h.logs.PurgeEvents(ctx, body.Severity, body.Older)
	if err != nil {
		writeError(w, 400, "invalid log request")
		return
	}
	noteAuditMeta(r, admin, "logs.purge", "panel_events", "", map[string]any{"severity": body.Severity, "older_than_days": body.Older, "deleted": deleted})
	writeJSON(w, 200, map[string]any{"deleted": deleted, "target": "panel_events"})
}

func decodePurge(w http.ResponseWriter, r *http.Request, dest any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	if err != nil || len(raw) == 0 {
		raw = []byte(`{}`)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(dest) != nil || dec.More() {
		writeError(w, 400, "invalid log request")
		return false
	}
	return true
}

func auditFilter(r *http.Request) (panellog.AuditFilter, bool) {
	var filter panellog.AuditFilter
	values := r.URL.Query()
	for key := range values {
		switch key {
		case "limit", "cursor", "action", "actor", "target_type", "target_id", "from", "to":
		default:
			return filter, false
		}
		if len(values[key]) != 1 {
			return filter, false
		}
	}
	limit, ok := optionalInt(values.Get("limit"), 1, 500)
	if !ok {
		return filter, false
	}
	filter.Limit = limit
	cursor, ok := optionalID(values.Get("cursor"))
	if !ok {
		return filter, false
	}
	filter.Cursor = cursor
	actor, ok := optionalID(values.Get("actor"))
	if !ok {
		return filter, false
	}
	filter.Actor = actor
	filter.Action = values.Get("action")
	filter.Type = values.Get("target_type")
	filter.Target = values.Get("target_id")
	if len(filter.Action) > 96 || len(filter.Type) > 64 || len(filter.Target) > 96 {
		return filter, false
	}
	from, ok := optionalTime(values.Get("from"))
	if !ok {
		return filter, false
	}
	to, ok := optionalTime(values.Get("to"))
	if !ok {
		return filter, false
	}
	filter.From, filter.To = from, to
	return filter, true
}

func eventFilter(r *http.Request) (panellog.EventFilter, bool) {
	var filter panellog.EventFilter
	values := r.URL.Query()
	for key := range values {
		switch key {
		case "limit", "cursor", "severity", "source", "q", "from", "to":
		default:
			return filter, false
		}
		if len(values[key]) != 1 {
			return filter, false
		}
	}
	limit, ok := optionalInt(values.Get("limit"), 1, 500)
	if !ok {
		return filter, false
	}
	filter.Limit = limit
	cursor, ok := optionalID(values.Get("cursor"))
	if !ok {
		return filter, false
	}
	filter.Cursor = cursor
	filter.Severity = values.Get("severity")
	filter.Source = values.Get("source")
	filter.Search = values.Get("q")
	if filter.Severity != "" && filter.Severity != "error" && filter.Severity != "warn" && filter.Severity != "info" {
		return filter, false
	}
	if filter.Source != "" && !knownLogSource(filter.Source) || len(filter.Search) > 128 {
		return filter, false
	}
	from, ok := optionalTime(values.Get("from"))
	if !ok {
		return filter, false
	}
	to, ok := optionalTime(values.Get("to"))
	if !ok {
		return filter, false
	}
	filter.From, filter.To = from, to
	return filter, true
}

func knownLogSource(value string) bool {
	switch value {
	case "panel", "agent", "collector", "sync", "openvpn", "wireguard", "anyconnect", "l2tp":
		return true
	default:
		return false
	}
}

func optionalInt(value string, min, max int) (int, bool) {
	if value == "" {
		return 0, true
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < min || number > max || strconv.Itoa(number) != value {
		return 0, false
	}
	return number, true
}

func optionalID(value string) (*int64, bool) {
	if value == "" {
		return nil, true
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 1 || strconv.FormatInt(number, 10) != value {
		return nil, false
	}
	return &number, true
}

func optionalTime(value string) (*time.Time, bool) {
	if value == "" {
		return nil, true
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return nil, false
	}
	parsed = parsed.UTC()
	return &parsed, true
}

func auditJSON(row panellog.AuditRow) map[string]any {
	meta := json.RawMessage(row.Meta)
	return map[string]any{
		"id": row.ID, "actor_user_id": row.Actor, "actor_username": row.ActorName,
		"action": row.Action, "target_type": row.TargetType, "target_id": row.TargetID,
		"ip_address": row.IP, "user_agent": row.Agent, "metadata": meta,
		"created_at": row.Created.UTC().Format(time.RFC3339),
	}
}

func eventJSON(row panellog.EventRow) map[string]any {
	return map[string]any{
		"id": row.ID, "severity": row.Severity, "source": row.Source, "logger_name": row.Logger,
		"message": row.Message, "context": json.RawMessage(row.Context),
		"created_at": row.Created.UTC().Format(time.RFC3339),
	}
}
