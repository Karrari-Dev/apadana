package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/protocols/sessionview"
)

var errSessionQuery = errors.New("invalid session query")

type SessionSource interface {
	Current() []wgservice.ObservedSession
}

type sessionsHandler struct {
	service *wgservice.Service
	origin  string
	source  SessionSource
	slots   chan struct{}
	mu      sync.Mutex
	hidden  map[string]time.Time
}

func NewSessionsHandler(service *wgservice.Service, origin string, source SessionSource) (*sessionsHandler, error) {
	canonical, err := canonicalOrigin(origin)
	if service == nil || err != nil {
		return nil, ErrInvalid
	}
	return &sessionsHandler{service: service, origin: canonical, source: source, slots: make(chan struct{}, 16)}, nil
}

func (h *sessionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	kind, ok := sessionRoute(r.URL.Path, r.URL.RawPath)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	if kind == "/api/v1/sessions/disconnect" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, 405, "method not allowed")
			return
		}
		h.disconnect(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	if !transportPermitted(r, h.origin) || !wgNoBody(r) {
		writeError(w, 400, "unexpected request")
		return
	}
	if h == nil || h.service == nil || h.slots == nil {
		writeError(w, 503, "sessions unavailable")
		return
	}
	if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	query, err := parseSessionQuery(kind, r.URL.RawQuery)
	if err != nil {
		writeError(w, 422, "invalid session filter")
		return
	}
	proof, ok := serviceProof(w, r, h.origin, "stats.read", false)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "sessions busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rows, err := h.service.LiveSessions(ctx, proof.hash, observedSessions(h.source))
	if err != nil {
		if errors.Is(err, wgservice.ErrUnauthorized) || errors.Is(err, wgservice.ErrForbidden) {
			writeWGUsersFailure(w, err)
			return
		}
		writeError(w, 503, "sessions unavailable")
		return
	}
	remote, remoteErr := h.service.RemoteLive(ctx, proof.hash)
	if remoteErr != nil {
		writeError(w, 503, "sessions unavailable")
		return
	}
	rows = append(rows, remote...)
	if ctx.Err() != nil {
		writeError(w, 503, "sessions unavailable")
		return
	}
	visible := h.withoutHidden(rows)
	if kind == "/api/v1/sessions/stats-by-node" {
		totals, err := h.service.NodeTraffic(ctx, proof.hash)
		if errors.Is(err, wgservice.ErrForbidden) {
			writeJSON(w, 200, sessionStats(visible))
			return
		}
		if errors.Is(err, wgservice.ErrUnauthorized) {
			writeWGUsersFailure(w, err)
			return
		}
		if err != nil {
			writeError(w, 503, "sessions unavailable")
			return
		}
		writeJSON(w, 200, nodeTrafficStats(visible, totals))
		return
	}
	writeSession(w, kind, visible, query)
}

func (h *sessionsHandler) disconnect(w http.ResponseWriter, r *http.Request) {
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, "unexpected request")
		return
	}
	if h == nil || h.service == nil || h.slots == nil {
		writeError(w, 503, "session_unavailable")
		return
	}
	proof, ok := serviceProof(w, r, h.origin, "users.write", true)
	if !ok {
		return
	}
	defer clear(proof.raw[:])
	var body struct {
		SessionID string `json:"session_id"`
		Protocol  string `json:"protocol"`
		UserID    int64  `json:"user_id"`
		NodeID    int64  `json:"node_id"`
	}
	if r.Body == nil || json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body) != nil {
		writeError(w, 400, "invalid request")
		return
	}
	protocol, id, ok := splitLiveSession(body.SessionID)
	if !ok || body.Protocol != "" && body.Protocol != protocol {
		writeError(w, 422, "invalid session filter")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "sessions busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rows, err := h.service.LiveSessions(ctx, proof.hash, observedSessions(h.source))
	if err != nil {
		if errors.Is(err, wgservice.ErrUnauthorized) || errors.Is(err, wgservice.ErrForbidden) {
			writeWGUsersFailure(w, err)
			return
		}
		writeError(w, 503, "session_unavailable")
		return
	}
	remote, remoteErr := h.service.RemoteLive(ctx, proof.hash)
	if remoteErr != nil {
		writeError(w, 503, "session_unavailable")
		return
	}
	rows = append(rows, remote...)
	target := protocol + ":" + id
	var matched []wgservice.PublicSession
	for _, row := range rows {
		if row.SessionID != target || row.Protocol != protocol {
			continue
		}
		if body.UserID != 0 && row.UserID != body.UserID {
			continue
		}
		if body.NodeID != 0 && row.NodeID != body.NodeID {
			continue
		}
		matched = append(matched, row)
	}
	if len(matched) == 0 {
		writeError(w, 404, "not found")
		return
	}
	if len(matched) != 1 {
		writeError(w, 422, "invalid session filter")
		return
	}
	chosen := matched[0]
	if !chosen.PanelHost {
		if err = h.service.QueueNodeDisconnect(ctx, proof.hash, chosen.NodeID, protocol, id, chosen.Username); err != nil {
			writeError(w, 503, "session_unavailable")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"accepted": false, "pending": true, "session_id": target, "message": "disconnecting"})
		return
	}
	if err = sessionview.AppendStop(sessionview.Directory, protocol, id); err != nil {
		if errors.Is(err, os.ErrInvalid) {
			writeError(w, 422, "invalid session filter")
			return
		}
		writeError(w, 503, "session_unavailable")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": false, "pending": true, "session_id": target, "message": "disconnecting"})
}

func (h *sessionsHandler) rememberDisconnect(id string) {
	if h == nil || id == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hidden == nil {
		h.hidden = map[string]time.Time{}
	}
	h.hidden[id] = time.Now().Add(30 * time.Second)
}

func (h *sessionsHandler) withoutHidden(rows []wgservice.PublicSession) []wgservice.PublicSession {
	if h == nil {
		return rows
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.hidden) == 0 {
		return rows
	}
	now := time.Now()
	present := map[string]bool{}
	for _, row := range rows {
		present[row.SessionID] = true
	}
	for id, until := range h.hidden {
		if !present[id] || now.After(until) {
			delete(h.hidden, id)
		}
	}
	if len(h.hidden) == 0 {
		return rows
	}
	out := make([]wgservice.PublicSession, 0, len(rows))
	for _, row := range rows {
		if _, hide := h.hidden[row.SessionID]; hide {
			continue
		}
		out = append(out, row)
	}
	return out
}

func observedSessions(source SessionSource) []wgservice.LiveObserved {
	rows, fresh := sessionview.ReadLive(time.Now())
	return projectObserved(rows, fresh, source)
}

func projectObserved(rows []sessionview.Row, fresh bool, source SessionSource) []wgservice.LiveObserved {
	if fresh {
		return mergeObserved(rows, nil)
	}
	return mergeObserved(nil, source)
}

func mergeObserved(file []sessionview.Row, source SessionSource) []wgservice.LiveObserved {
	out := make([]wgservice.LiveObserved, 0, len(file)+8)
	seen := map[string]bool{}
	for _, row := range file {
		key := row.Protocol + ":" + row.ID
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, wgservice.LiveObserved{Protocol: row.Protocol, ID: row.ID, Subject: row.Subject, IP: row.IP, Up: row.Up, Down: row.Down, Connected: row.Connected})
	}
	if source == nil {
		return out
	}
	for _, row := range source.Current() {
		key := "openvpn:" + row.ClientID
		if row.ClientID == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, wgservice.LiveObserved{Protocol: "openvpn", ID: row.ClientID, Subject: row.Name, IP: row.RealHost, Up: row.Upload, Down: row.Download, Connected: row.Connected})
	}
	return out
}

func splitLiveSession(value string) (string, string, bool) {
	protocol, id, ok := strings.Cut(value, ":")
	if !ok || strings.Contains(id, ":") || id == "" {
		return "", "", false
	}
	switch protocol {
	case "openvpn", "wireguard", "anyconnect", "l2tp_ipsec":
		return protocol, id, true
	default:
		return "", "", false
	}
}

func sessionRoute(path, raw string) (string, bool) {
	if raw != "" || len(path) > 128 {
		return "", false
	}
	switch path {
	case "/api/v1/sessions", "/api/v1/sessions/disconnect", "/api/v1/sessions/online-user-ids", "/api/v1/sessions/online-counts", "/api/v1/sessions/stats-by-node":
		return path, true
	default:
		return "", false
	}
}

type sessionQuery struct {
	userID     int64
	username   string
	protocols  map[string]bool
	nodeID     int64
	only       map[int64]bool
	activeOnly bool
	limit      int
	offset     int
}

func parseSessionQuery(kind, raw string) (sessionQuery, error) {
	out := sessionQuery{limit: 50}
	if kind == "/api/v1/sessions/online-user-ids" {
		return parseOnlineIDQuery(raw)
	}
	if raw == "" {
		return out, nil
	}
	if kind != "/api/v1/sessions" || len(raw) > 512 {
		return sessionQuery{}, errSessionQuery
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return sessionQuery{}, errSessionQuery
	}
	for key, list := range values {
		if len(list) != 1 {
			return sessionQuery{}, errSessionQuery
		}
		value := list[0]
		switch key {
		case "user_id":
			id, ok := exportPublicID(value)
			if !ok {
				return sessionQuery{}, errSessionQuery
			}
			out.userID = id
		case "username":
			if len(value) > 96 || strings.ContainsAny(value, "\r\n\x00") {
				return sessionQuery{}, errSessionQuery
			}
			out.username = value
		case "protocol":
			out.protocols, err = sessionProtocols(value)
			if err != nil {
				return sessionQuery{}, err
			}
		case "node_id":
			id, ok := exportPublicID(value)
			if !ok {
				return sessionQuery{}, errSessionQuery
			}
			out.nodeID = id
		case "active_only":
			if value != "true" {
				return sessionQuery{}, errSessionQuery
			}
			out.activeOnly = true
		case "limit":
			out.limit, err = boundedInt(value, 1, 500)
			if err != nil {
				return sessionQuery{}, err
			}
		case "offset":
			out.offset, err = boundedInt(value, 0, 1000000)
			if err != nil {
				return sessionQuery{}, err
			}
		default:
			return sessionQuery{}, errSessionQuery
		}
	}
	return out, nil
}

func sessionProtocols(value string) (map[string]bool, error) {
	parts := strings.Split(value, ",")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, errSessionQuery
	}
	out := make(map[string]bool, len(parts))
	for _, part := range parts {
		switch part {
		case "l2tp":
			part = "l2tp_ipsec"
		}
		switch part {
		case "openvpn", "wireguard", "anyconnect", "l2tp_ipsec":
			if out[part] {
				return nil, errSessionQuery
			}
			out[part] = true
		default:
			return nil, errSessionQuery
		}
	}
	return out, nil
}

func boundedInt(value string, min, max int) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < min || n > max || strconv.Itoa(n) != value {
		return 0, errSessionQuery
	}
	return n, nil
}

func writeSession(w http.ResponseWriter, kind string, rows []wgservice.PublicSession, query sessionQuery) {
	switch kind {
	case "/api/v1/sessions/online-user-ids":
		writeJSON(w, 200, onlineIDs(rows, query.only))
	case "/api/v1/sessions/online-counts":
		writeJSON(w, 200, onlineCounts(rows))
	case "/api/v1/sessions/stats-by-node":
		writeJSON(w, 200, sessionStats(rows))
	default:
		page, total := selectSessions(rows, query)
		w.Header().Set("X-Total-Count", strconv.Itoa(total))
		writeJSON(w, 200, page)
	}
}

func selectSessions(rows []wgservice.PublicSession, query sessionQuery) ([]wgservice.PublicSession, int) {
	matched := make([]wgservice.PublicSession, 0, len(rows))
	for _, row := range rows {
		if query.userID != 0 && row.UserID != query.userID {
			continue
		}
		if query.nodeID != 0 && row.NodeID != query.nodeID {
			continue
		}
		if query.username != "" && !strings.Contains(strings.ToLower(row.Username), strings.ToLower(query.username)) {
			continue
		}
		if query.protocols != nil && !query.protocols[row.Protocol] {
			continue
		}
		if query.activeOnly && !row.Active {
			continue
		}
		matched = append(matched, row)
	}
	total := len(matched)
	if query.offset >= total {
		return []wgservice.PublicSession{}, total
	}
	end := query.offset + query.limit
	if query.limit < 1 || end > total {
		end = total
	}
	return append([]wgservice.PublicSession{}, matched[query.offset:end]...), total
}

func parseOnlineIDQuery(raw string) (sessionQuery, error) {
	out := sessionQuery{limit: 50}
	if raw == "" {
		return out, nil
	}
	if len(raw) > 512 {
		return sessionQuery{}, errSessionQuery
	}
	values, err := url.ParseQuery(raw)
	if err != nil || len(values) != 1 || len(values["ids"]) != 1 {
		return sessionQuery{}, errSessionQuery
	}
	parts := strings.Split(values["ids"][0], ",")
	if len(parts) == 0 || len(parts) > 50 {
		return sessionQuery{}, errSessionQuery
	}
	out.only = make(map[int64]bool, len(parts))
	for _, part := range parts {
		id, ok := exportPublicID(part)
		if !ok || out.only[id] {
			return sessionQuery{}, errSessionQuery
		}
		out.only[id] = true
	}
	return out, nil
}

func onlineIDs(rows []wgservice.PublicSession, only map[int64]bool) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(rows))
	for _, row := range rows {
		if row.UserID < 1 || seen[row.UserID] || only != nil && !only[row.UserID] {
			continue
		}
		seen[row.UserID] = true
		out = append(out, row.UserID)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func onlineCounts(rows []wgservice.PublicSession) map[string]int {
	out := map[string]int{}
	for _, row := range rows {
		if row.UserID < 1 {
			continue
		}
		out[strconv.FormatInt(row.UserID, 10)]++
	}
	return out
}

type sessionNodeStats struct {
	NodeID int64 `json:"node_id"`
	Count  int   `json:"session_count"`
	Up     int64 `json:"bytes_up"`
	Down   int64 `json:"bytes_down"`
	Total  int64 `json:"bytes_total"`
}

func nodeTrafficStats(rows []wgservice.PublicSession, totals []wgservice.NodeTraffic) []sessionNodeStats {
	counts := map[int64]int{}
	for _, row := range rows {
		counts[row.NodeID]++
	}
	byID := map[int64]sessionNodeStats{}
	order := make([]int64, 0, len(totals)+len(counts))
	for _, item := range totals {
		if item.Up > 1<<62-item.Down {
			continue
		}
		byID[item.NodeID] = sessionNodeStats{NodeID: item.NodeID, Count: counts[item.NodeID], Up: item.Up, Down: item.Down, Total: item.Up + item.Down}
		order = append(order, item.NodeID)
	}
	for id, count := range counts {
		if _, ok := byID[id]; ok {
			continue
		}
		byID[id] = sessionNodeStats{NodeID: id, Count: count}
		order = append(order, id)
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	out := make([]sessionNodeStats, 0, len(order))
	seen := map[int64]bool{}
	for _, id := range order {
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, byID[id])
	}
	return out
}

func sessionStats(rows []wgservice.PublicSession) []sessionNodeStats {
	byNode := map[int64]*sessionNodeStats{}
	order := make([]int64, 0, len(rows))
	for _, row := range rows {
		item := byNode[row.NodeID]
		if item == nil {
			item = &sessionNodeStats{NodeID: row.NodeID}
			byNode[row.NodeID] = item
			order = append(order, row.NodeID)
		}
		item.Count++
		item.Up += row.BytesUp
		item.Down += row.BytesDown
		item.Total = item.Up + item.Down
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	out := make([]sessionNodeStats, 0, len(order))
	for _, id := range order {
		out = append(out, *byNode[id])
	}
	return out
}
