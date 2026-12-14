package httpapi

import (
	"context"
	"net/http"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type trafficQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

type trafficProtocolSnapshot map[string]map[string][2]int64

func (s trafficProtocolSnapshot) ProtocolUsage() map[string]map[string][2]int64 { return s }

type trafficHandler struct {
	read   trafficQueryer
	pool   *pgxpool.Pool
	ids    *identity.Store
	origin string
	live   SessionSource
	usage  ProtocolUsageSource
}

func SetTrafficLive(h http.Handler, source SessionSource) {
	if t, ok := h.(*trafficHandler); ok && source != nil {
		t.live = source
	}
}

func NewTrafficHandler(pool *pgxpool.Pool, ids *identity.Store, origin string) (http.Handler, error) {
	if pool == nil || ids == nil {
		return nil, ErrInvalid
	}
	canonical, err := canonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	return &trafficHandler{pool: pool, ids: ids, origin: canonical}, nil
}

func (h *trafficHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	kind := ""
	var userID int64
	switch r.URL.Path {
	case "/api/v1/traffic/summary":
		kind = "summary"
	case "/api/v1/traffic/analytics":
		kind = "analytics"
	case "/api/v1/traffic/reseller-series":
		kind = "reseller-series"
	case "/api/v1/traffic/reseller-protocols":
		kind = "reseller-protocols"
	case "/api/v1/traffic/reseller-alerts":
		kind = "reseller-alerts"
	default:
		id, ok := trafficUserPath(r.URL.Path)
		if !ok {
			writeError(w, 404, "not found")
			return
		}
		kind, userID = "user", id
	}
	if r.URL.RawQuery != "" && !(kind == "analytics" && (r.URL.RawQuery == "range=daily" || r.URL.RawQuery == "range=weekly" || r.URL.RawQuery == "range=monthly")) {
		writeError(w, 400, "invalid traffic request")
		return
	}
	if !transportPermitted(r, h.origin) || r.ContentLength > 0 {
		writeError(w, 400, "unexpected request")
		return
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return
	}
	defer clear(access.proof.raw[:])
	if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var admin identity.Admin
	if access.keyID != 0 {
		if !access.allow("stats.read") {
			writeError(w, 403, "insufficient scope")
			return
		}
		admin = access.admin
	} else {
		admin, err = h.ids.Authenticate(ctx, access.proof.hash)
		if err != nil || (admin.Role != "admin" && admin.Role != "reseller") {
			writeError(w, 401, "authentication required")
			return
		}
	}
	if (kind == "reseller-series" || kind == "reseller-alerts" || kind == "reseller-protocols") && admin.Role != "reseller" {
		writeError(w, 403, "reseller required")
		return
	}
	if kind == "reseller-protocols" {
		protocols, err := h.resellerProtocols(ctx, admin.ID)
		if err != nil {
			writeError(w, 503, "traffic unavailable")
			return
		}
		writeJSON(w, 200, struct {
			ByProtocol []trafficProtocol `json:"by_protocol"`
		}{ByProtocol: protocols})
		return
	}
	if kind == "reseller-alerts" {
		out, err := h.resellerAlerts(ctx, admin.ID)
		if err != nil {
			writeError(w, 503, "traffic unavailable")
			return
		}
		writeJSON(w, 200, out)
		return
	}
	if kind == "reseller-series" {
		series, err := h.resellerSeries(ctx, admin.ID)
		if err != nil {
			writeError(w, 503, "traffic unavailable")
			return
		}
		writeJSON(w, 200, struct {
			Series []trafficPoint `json:"series"`
		}{Series: series})
		return
	}
	if kind == "user" {
		out, found, err := h.userReport(ctx, admin.ID, userID)
		if err != nil {
			writeError(w, 503, "traffic unavailable")
			return
		}
		if !found {
			writeError(w, 404, "not found")
			return
		}
		writeJSON(w, 200, out)
		return
	}
	span := "daily"
	switch r.URL.RawQuery {
	case "range=weekly":
		span = "weekly"
	case "range=monthly":
		span = "monthly"
	}
	out, err := h.report(ctx, admin.ID, kind == "analytics", span, admin.Role == "admin")
	if err != nil {
		writeError(w, 503, "traffic unavailable")
		return
	}
	if kind == "summary" {
		writeJSON(w, 200, out.Summary)
		return
	}
	writeJSON(w, 200, out)
}
