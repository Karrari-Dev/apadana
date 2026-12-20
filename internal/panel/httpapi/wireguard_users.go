package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/ocserv"
	"apadana.local/apadana/internal/protocols/openvpn"
)

const wgUsersPrefix = "/api/v1/users"

const (
	wgUsersReadBudget   = 5 * time.Second
	wgUsersChangeBudget = 30 * time.Second
)

func wgUsersBudget(method string) time.Duration {
	if method == http.MethodGet {
		return wgUsersReadBudget
	}
	return wgUsersChangeBudget
}

type wireGuardUsersHandler struct {
	service  *wgservice.Service
	origin   string
	slots    chan struct{}
	sessions *sessionsHandler
}

func (wireGuardUsersHandler) String() string               { return "httpapi.WireGuardUsersHandler[redacted]" }
func (wireGuardUsersHandler) GoString() string             { return "httpapi.WireGuardUsersHandler[redacted]" }
func (h wireGuardUsersHandler) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, h.String()) }

func NewWireGuardUsersHandler(service *wgservice.Service, origin string, source ...*sessionsHandler) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if service == nil || err != nil || len(source) > 1 {
		return nil, ErrInvalid
	}
	sessions := &sessionsHandler{service: service}
	if len(source) == 1 {
		if source[0] == nil || source[0].service != service {
			return nil, ErrInvalid
		}
		sessions = source[0]
	}
	return &wireGuardUsersHandler{service: service, origin: canonical, slots: make(chan struct{}, 16), sessions: sessions}, nil
}

type wgUserDTO struct {
	ID              int64                      `json:"id"`
	Username        string                     `json:"username"`
	ResellerOwner   string                     `json:"reseller_owner,omitempty"`
	Note            *string                    `json:"note"`
	Tags            []string                   `json:"tags"`
	OpenVPN         bool                       `json:"openvpn_enabled"`
	WireGuard       bool                       `json:"wireguard_enabled"`
	AnyConnect      bool                       `json:"anyconnect_enabled"`
	L2TP            bool                       `json:"l2tp_ipsec_enabled"`
	Volume          *int64                     `json:"data_limit_bytes"`
	Speed           *int64                     `json:"speed_limit_kbps"`
	Connections     *int64                     `json:"max_connections"`
	Devices         int64                      `json:"wireguard_devices"`
	ConnectionMode  string                     `json:"connection_limit_mode"`
	ExpiryType      string                     `json:"expiry_type"`
	ExpiryDays      *int64                     `json:"expiry_days"`
	ExpiryAt        *time.Time                 `json:"expiry_date"`
	Active          bool                       `json:"is_active"`
	NodeIDs         []int64                    `json:"node_ids"`
	Revision        int64                      `json:"revision"`
	Deleted         bool                       `json:"deleted"`
	CreatedAt       time.Time                  `json:"created_at"`
	UpdatedAt       time.Time                  `json:"updated_at"`
	WireGuardUsage  wgservice.WireGuardUsage   `json:"wireguard_usage"`
	WireGuardSync   []wgservice.WireGuardSync  `json:"wireguard_sync"`
	WireGuardPolicy *wgservice.WireGuardPolicy `json:"wireguard_policy"`
	LocationSync    string                     `json:"location_sync,omitempty"`
	TieredSpeed     *wgservice.TieredSpeedState `json:"tiered_speed,omitempty"`
}

func (wgUserDTO) String() string               { return "httpapi.WireGuardUserDTO[redacted]" }
func (wgUserDTO) GoString() string             { return "httpapi.WireGuardUserDTO[redacted]" }
func (d wgUserDTO) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, d.String()) }

type wgUserWriteDTO struct {
	wgUserDTO
	Accepted        bool  `json:"accepted"`
	Replay          bool  `json:"replay"`
	DesiredRevision int64 `json:"desired_revision"`
}

func (wgUserWriteDTO) String() string               { return "httpapi.WireGuardUserWriteDTO[redacted]" }
func (wgUserWriteDTO) GoString() string             { return "httpapi.WireGuardUserWriteDTO[redacted]" }
func (d wgUserWriteDTO) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, d.String()) }

type wgUsersPageDTO struct {
	Items      []wgUserDTO `json:"items"`
	Total      int64       `json:"total_count"`
	Limit      int         `json:"limit"`
	Offset     int         `json:"offset"`
	NextCursor *int64      `json:"next_cursor"`
}

func (wgUsersPageDTO) String() string               { return "httpapi.WireGuardUsersPageDTO[redacted]" }
func (wgUsersPageDTO) GoString() string             { return "httpapi.WireGuardUsersPageDTO[redacted]" }
func (d wgUsersPageDTO) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, d.String()) }

func wgUserRoute(path, rawPath string) (kind string, id int64, status int) {
	if len(path) > 256 {
		return "", 0, 414
	}
	if rawPath != "" {
		return "", 0, 404
	}
	if path == wgUsersPrefix {
		return "collection", 0, 0
	}
	if path == wgUsersPrefix+"/stats" {
		return "stats", 0, 0
	}
	if !strings.HasPrefix(path, wgUsersPrefix+"/") {
		return "", 0, 404
	}
	tail := strings.TrimPrefix(path, wgUsersPrefix+"/")
	kind = "user"
	if strings.HasSuffix(tail, "/wireguard/retry") {
		tail = strings.TrimSuffix(tail, "/wireguard/retry")
		kind = "retry"
	} else if strings.HasSuffix(tail, "/wireguard/rekey") {
		tail = strings.TrimSuffix(tail, "/wireguard/rekey")
		kind = "rekey"
	} else if strings.HasSuffix(tail, "/usage/reset") {
		tail = strings.TrimSuffix(tail, "/usage/reset")
		kind = "reset"
	}
	if strings.Contains(tail, "/") || tail == "" {
		return "", 0, 404
	}
	id, valid := exportPublicID(tail)
	if !valid {
		return "", 0, 400
	}
	return kind, id, 0
}

func (h *wireGuardUsersHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h == nil || h.service == nil || h.slots == nil {
		writeError(w, 503, "users unavailable")
		return
	}
	if userID, nodeID, match, status := resyncPath(r.URL.Path); match {
		if status != 0 {
			writeError(w, status, "invalid user route")
			return
		}
		h.serveResync(w, r, userID, nodeID)
		return
	}
	if r.URL.Path == wgUsersPrefix+"/bulk/create" {
		h.serveBulkCreate(w, r)
		return
	}
	switch bulkRoute(r.URL.Path) {
	case "action":
		h.serveBulkAction(w, r)
		return
	case "status":
		h.serveBulkActionStatus(w, r)
		return
	case "scope":
		h.serveBulkScope(w, r)
		return
	case "templates":
		h.serveBulkTemplates(w, r)
		return
	}
	kind, id, status := wgUserRoute(r.URL.Path, r.URL.RawPath)
	if status != 0 {
		writeError(w, status, "invalid user route")
		return
	}
	allow := "GET, PATCH, DELETE"
	valid := r.Method == "GET" || r.Method == "PATCH" || r.Method == "DELETE"
	if kind == "collection" {
		allow = "GET, POST"
		valid = r.Method == "GET" || r.Method == "POST"
	}
	if kind == "stats" {
		allow, valid = "GET", r.Method == http.MethodGet
	}
	if kind == "rekey" || kind == "retry" || kind == "reset" {
		allow = "POST"
		valid = r.Method == "POST"
	}
	if !valid {
		w.Header().Set("Allow", allow)
		writeError(w, 405, "method not allowed")
		return
	}
	if !transportPermitted(r, h.origin) {
		writeError(w, 400, transportRequired(h.origin))
		return
	}
	scope := "users.read"
	if r.Method != http.MethodGet {
		scope = "users.write"
	}
	proof, ok := serviceProof(w, r, h.origin, scope, r.Method != http.MethodGet)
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
	if err := ctx.Err(); err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	if kind == "stats" || kind == "collection" && r.Method == "GET" {
		if !wgNoBody(r) {
			writeError(w, 400, "unexpected request body")
			return
		}
		filterQuery := r.URL.RawQuery
		if kind == "stats" {
			q, err := url.ParseQuery(filterQuery)
			if err != nil || len(q) > 1 || len(q) == 1 && len(q["owner"]) != 1 {
				writeError(w, 422, "invalid or unsupported user filter")
				return
			}
		}
		filter, err := wgUserFilter(filterQuery)
		if err != nil {
			writeError(w, 422, "invalid or unsupported user filter")
			return
		}
		if kind == "stats" || filter.OnlineIDs != nil {
			ids, err := h.liveUserIDs(ctx, proof.hash)
			if err != nil {
				writeWGUsersFailure(w, err)
				return
			}
			filter.OnlineIDs = ids
		}
		if kind == "stats" {
			stats, err := h.service.UserStats(ctx, proof.hash, filter.Owner, filter.OnlineIDs)
			if err != nil {
				writeWGUsersFailure(w, err)
				return
			}
			writeJSON(w, 200, stats)
			return
		}
		page, err := h.service.List(ctx, proof.hash, filter)
		if err != nil {
			writeWGUsersFailure(w, err)
			return
		}
		dtos, err := h.publicUsers(ctx, proof.hash, page.Items)
		if err != nil {
			writeWGUsersFailure(w, err)
			return
		}
		for i := range dtos {
			dtos[i].ResellerOwner = page.OwnerLabels[page.Items[i].OwnerID]
		}
		writeJSON(w, 200, wgUsersPageDTO{Items: dtos, Total: page.Total, Limit: page.Limit, Offset: page.Offset})
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, 400, "unexpected query")
		return
	}
	if r.Method == "GET" {
		if !wgNoBody(r) {
			writeError(w, 400, "unexpected request body")
			return
		}
		account, err := h.service.Get(ctx, proof.hash, id)
		if err != nil {
			writeWGUsersFailure(w, err)
			return
		}
		h.respondAccount(w, ctx, proof.hash, account, 200, false, false)
		return
	}
	op, ok := wgOperationHeader(r)
	if !ok {
		writeError(w, 400, "Idempotency-Key is required and must be a canonical UUID")
		return
	}
	var revision int64
	if kind != "collection" {
		var code int
		revision, code = wgRevisionHeader(r)
		if code != 0 {
			writeError(w, code, "strong If-Match revision is required")
			return
		}
	}
	if r.Method == "DELETE" || kind == "reset" {
		if !wgNoBody(r) {
			writeError(w, 400, "unexpected request body")
			return
		}
		act := h.service.Delete
		if kind == "reset" {
			result, err := h.service.ResetUsage(ctx, proof.hash, op, id, revision, true)
			if err != nil {
				writeWGUsersFailure(w, err)
				return
			}
			h.noteUser(r, ctx, proof.hash, "traffic.reset", result.Account.ID, result.Replay)
			h.respondAccount(w, ctx, proof.hash, result.Account, 202, true, result.Replay)
			return
		}
		result, err := act(ctx, proof.hash, op, id, revision)
		if err != nil {
			writeWGUsersFailure(w, err)
			return
		}
		h.noteUser(r, ctx, proof.hash, "user.delete", result.Account.ID, result.Replay)
		h.respondAccount(w, ctx, proof.hash, result.Account, 202, true, result.Replay)
		return
	}

	bodyDeadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(bodyDeadline)
	body, err := wgReadUserObject(r)
	if err != nil {
		writeError(w, 400, "invalid user request body")
		return
	}
	if err := ctx.Err(); err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	if kind == "rekey" || kind == "retry" {
		node, gen, peer, err := wgRekeyBody(body)
		if err != nil {
			writeError(w, 400, "invalid "+kind+" request")
			return
		}
		act := h.service.RotateKey
		if kind == "retry" {
			act = h.service.RetryCreate
		}
		result, err := act(ctx, proof.hash, op, id, revision, node, gen, peer)
		if err != nil {
			writeWGUsersFailure(w, err)
			return
		}
		h.noteUser(r, ctx, proof.hash, "user.update", result.Account.ID, result.Replay)
		h.respondAccount(w, ctx, proof.hash, result.Account, 202, true, result.Replay)
		return
	}
	input, err := wgUserPatch(body)
	if errors.Is(err, errL2TPAt) {
		writeError(w, 400, l2tpAtDetail)
		return
	}
	if err != nil {
		writeError(w, 400, "invalid user request fields")
		return
	}
	defer func() {
		clear(input.OpenVPNPassword)
		clear(input.AnyConnectPassword)
		clear(input.L2TPPassword)
	}()
	if kind == "collection" {
		create, err := wgCreateInput(input)
		if err != nil {
			writeError(w, 400, "invalid create request")
			return
		}
		defer func() {
			clear(create.OpenVPNPassword)
			clear(create.AnyConnectPassword)
			clear(create.L2TPPassword)
		}()
		result, err := h.service.Create(ctx, proof.hash, op, create)
		if err != nil {
			writeWGUsersFailure(w, err)
			return
		}
		h.noteUser(r, ctx, proof.hash, "user.create", result.Account.ID, result.Replay)
		h.respondAccount(w, ctx, proof.hash, result.Account, 201, true, result.Replay)
		return
	}
	result, err := h.service.ChangeIfCurrent(ctx, proof.hash, op, id, revision, input)
	if err != nil {
		writeWGUsersFailure(w, err)
		return
	}
	h.noteUser(r, ctx, proof.hash, "user.update", result.Account.ID, result.Replay)
	h.respondAccount(w, ctx, proof.hash, result.Account, 202, true, result.Replay)
}

func (h *wireGuardUsersHandler) liveUserIDs(ctx context.Context, hash [32]byte) ([]int64, error) {
	local, err := h.service.LiveSessions(ctx, hash, observedSessions(h.sessions.source))
	if err != nil {
		return nil, err
	}
	remote, err := h.service.ActiveRemoteLive(ctx, hash)
	if err != nil {
		return nil, err
	}
	rows := append(local, remote...)
	h.sessions.mu.Lock()
	defer h.sessions.mu.Unlock()
	now := time.Now()
	visible := rows[:0]
	for _, row := range rows {
		if !h.sessions.hidden[row.SessionID].After(now) {
			visible = append(visible, row)
		}
	}
	return onlineIDs(visible, nil), ctx.Err()
}

func (h *wireGuardUsersHandler) noteUser(r *http.Request, ctx context.Context, hash [32]byte, action string, id int64, replay bool) {
	if replay || id < 1 {
		return
	}
	admin, err := h.service.Actor(ctx, hash)
	if err != nil {
		return
	}
	noteAudit(r, admin, action, "user", strconv.FormatInt(id, 10))
}

func wgNoBody(r *http.Request) bool { return r.ContentLength == 0 && len(r.TransferEncoding) == 0 }
func wgOperationHeader(r *http.Request) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	returnValue := ""
	if len(values) == 1 {
		returnValue = values[0]
	}
	return returnValue, len(values) == 1 && command.ValidID(returnValue)
}
func wgRevisionHeader(r *http.Request) (int64, int) {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		return 0, 428
	}
	if len(values) != 1 || len(values[0]) < 3 || len(values[0]) > 21 || values[0][0] != '"' || values[0][len(values[0])-1] != '"' {
		return 0, 400
	}
	text := values[0][1 : len(values[0])-1]
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != text {
		return 0, 400
	}
	return n, 0
}

func wgUserFilter(raw string) (wgservice.ListFilter, error) {
	f := wgservice.ListFilter{Limit: 100}
	if len(raw) > 2048 {
		return f, ErrInvalid
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return f, ErrInvalid
	}
	for key, values := range q {
		if len(values) != 1 || values[0] == "" && key != "username" {
			return f, ErrInvalid
		}
		text := values[0]
		switch key {
		case "limit", "offset":
			n, err := strconv.Atoi(text)
			if err != nil || strconv.Itoa(n) != text {
				return f, ErrInvalid
			}
			if key == "limit" {
				if n < 1 || n > 200 {
					return f, ErrInvalid
				}
				f.Limit = n
			} else {
				if n < 0 || n > 1000000 {
					return f, ErrInvalid
				}
				f.Offset = n
			}
		case "username":
			if !utf8.ValidString(text) || utf8.RuneCountInString(text) > 96 || strings.ContainsRune(text, 0) {
				return f, ErrInvalid
			}
			f.Search = strings.TrimSpace(text)
		case "status", "protocol":
			parts := strings.Split(text, ",")
			allowed := map[string]bool{"active": true, "disabled": true, "deleted": true, "expired": true}
			if key == "protocol" {
				allowed = map[string]bool{"openvpn": true, "wireguard": true, "anyconnect": true, "l2tp": true}
			}
			seen := map[string]bool{}
			for _, v := range parts {
				if !allowed[v] || seen[v] {
					return f, ErrInvalid
				}
				seen[v] = true
			}
			if key == "status" {
				f.Status = parts
			} else {
				f.Protocols = parts
			}
		case "node_id":
			parts := strings.Split(text, ",")
			if len(parts) > 50 {
				return f, ErrInvalid
			}
			seen := map[int64]bool{}
			for _, v := range parts {
				id, ok := exportPublicID(v)
				if !ok || seen[id] {
					return f, ErrInvalid
				}
				seen[id] = true
				f.NodeIDs = append(f.NodeIDs, id)
			}
		case "online":
			if text != "true" {
				return f, ErrInvalid
			}
			f.OnlineIDs = []int64{}
		case "owner":
			switch text {
			case "mine":
				f.Owner = wgservice.UsersOwnerMine
			case "all":
				f.Owner = wgservice.UsersOwnerAll
			default:
				id, ok := exportPublicID(text)
				if !ok {
					return f, ErrInvalid
				}
				f.Owner = id
			}
		default:
			return f, ErrInvalid
		}
	}
	return f, nil
}

func wgReadUserObject(r *http.Request) (map[string]json.RawMessage, error) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || r.Body == nil {
		return nil, ErrInvalid
	}
	if r.ContentLength > 16384 {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 16384 || !strictUnicodeJSON(raw) {
		return nil, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err = wgCheckJSONValue(decoder, 0); err != nil {
		return nil, ErrInvalid
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	var out map[string]json.RawMessage
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, ErrInvalid
	}
	return out, nil
}

func wgCheckJSONValue(d *json.Decoder, depth int) error {
	if depth > 8 {
		return ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return ErrInvalid
	}
	delim, container := token.(json.Delim)
	if !container {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			token, err := d.Token()
			if err != nil {
				return ErrInvalid
			}
			key, ok := token.(string)
			if !ok || seen[key] {
				return ErrInvalid
			}
			seen[key] = true
			if wgCheckJSONValue(d, depth+1) != nil {
				return ErrInvalid
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalid
		}
	case '[':
		for d.More() {
			if wgCheckJSONValue(d, depth+1) != nil {
				return ErrInvalid
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func wgNull(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }
func wgDecode[T any](raw json.RawMessage, out *T) error {
	if wgNull(raw) || json.Unmarshal(raw, out) != nil {
		return ErrInvalid
	}
	return nil
}
func wgStrings(raw json.RawMessage) ([]string, error) {
	var values []json.RawMessage
	if wgDecode(raw, &values) != nil {
		return nil, ErrInvalid
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		var text string
		if wgDecode(value, &text) != nil {
			return nil, ErrInvalid
		}
		out = append(out, text)
	}
	return out, nil
}
func wgInt(raw json.RawMessage) (int64, error) {
	var n int64
	if err := wgDecode(raw, &n); err != nil {
		return 0, err
	}
	return n, nil
}
func wgNullableInt(raw json.RawMessage) (*int64, error) {
	if wgNull(raw) {
		return nil, nil
	}
	n, err := wgInt(raw)
	if err != nil {
		return nil, err
	}
	return &n, nil
}
func sameOptionalInt(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
func wgVolume(raw json.RawMessage, scale int64) (*int64, error) {
	if wgNull(raw) {
		return nil, nil
	}
	text := string(raw)
	if scale == 1 {
		return wgNullableInt(raw)
	}
	if len(text) > 64 || text == "" || text[0] == '"' {
		return nil, ErrInvalid
	}
	if pos := strings.IndexAny(text, "eE"); pos >= 0 {
		exp, err := strconv.ParseInt(text[pos+1:], 10, 32)
		if err != nil || exp < -18 || exp > 18 {
			return nil, ErrInvalid
		}
	}
	value, ok := new(big.Rat).SetString(text)
	if !ok || value.Sign() < 0 {
		return nil, ErrInvalid
	}
	value.Mul(value, new(big.Rat).SetInt64(scale))
	if !value.IsInt() || !value.Num().IsInt64() {
		return nil, ErrInvalid
	}
	n := value.Num().Int64()
	return &n, nil
}

func wgUserPatch(body map[string]json.RawMessage) (wgservice.ChangeInput, error) {
	var out wgservice.ChangeInput
	var volumeSeen bool
	var volume *int64
	for key, raw := range body {
		var err error
		switch key {
		case "username":
			out.Username.Present = true
			err = wgDecode(raw, &out.Username.Value)
		case "note":
			out.Note.Present = true
			if !wgNull(raw) {
				var text string
				err = wgDecode(raw, &text)
				out.Note.Value = &text
			}
		case "tags":
			out.Tags.Present = true
			out.Tags.Value, err = wgStrings(raw)
		case "is_active":
			out.Active.Present = true
			err = wgDecode(raw, &out.Active.Value)
		case "node_ids":
			if !wgNull(raw) {
				out.NodeIDs.Present = true
				err = wgDecode(raw, &out.NodeIDs.Value)
				if len(out.NodeIDs.Value) < 1 || len(out.NodeIDs.Value) > 50 {
					err = ErrInvalid
				}
				for _, id := range out.NodeIDs.Value {
					if id < 1 || id > 9007199254740991 {
						err = ErrInvalid
					}
				}
			}
		case "data_limit_bytes", "data_limit_mb", "data_limit_gb":
			scale := int64(1)
			if key == "data_limit_mb" {
				scale = 1000000
			}
			if key == "data_limit_gb" {
				scale = 1000000000
			}
			var value *int64
			value, err = wgVolume(raw, scale)
			if err == nil && volumeSeen && !sameOptionalInt(volume, value) {
				err = ErrInvalid
			}
			if err == nil {
				volumeSeen = true
				volume = value
				out.Policy.VolumeBytes.Present = true
				out.Policy.VolumeBytes.Value = value
			}
		case "speed_limit_kbps":
			out.Policy.SpeedKbps.Present = true
			out.Policy.SpeedKbps.Value, err = wgNullableInt(raw)
		case "max_connections":
			out.Policy.MaxConnections.Present = true
			out.Policy.MaxConnections.Value, err = wgNullableInt(raw)
		case "connection_limit_mode":
			out.Policy.ConnectionMode.Present = true
			err = wgDecode(raw, &out.Policy.ConnectionMode.Value)
		case "openvpn_enabled":
			out.Policy.OpenVPNEnabled.Present = true
			err = wgDecode(raw, &out.Policy.OpenVPNEnabled.Value)
		case "wireguard_enabled":
			out.Policy.WireGuardEnabled.Present = true
			err = wgDecode(raw, &out.Policy.WireGuardEnabled.Value)
		case "anyconnect_enabled":
			out.Policy.AnyConnectEnabled.Present = true
			err = wgDecode(raw, &out.Policy.AnyConnectEnabled.Value)
		case "l2tp_ipsec_enabled":
			out.Policy.L2TPEnabled.Present = true
			err = wgDecode(raw, &out.Policy.L2TPEnabled.Value)
		case "openvpn_password":
			out.OpenVPNPassword, err = wgCredential(raw, openvpn.PasswordAccepted)
		case "anyconnect_password":
			out.AnyConnectPassword, err = wgCredential(raw, ocserv.PasswordAccepted)
		case "l2tp_password":
			out.L2TPPassword, err = wgCredential(raw, l2tp.PasswordAccepted)
			if err == nil && len(out.L2TPPassword) > 0 && out.L2TPPassword[0] == '@' {
				clear(out.L2TPPassword)
				out.L2TPPassword = nil
				err = errL2TPAt
			}
		case "expiry_type":
			out.Policy.ExpiryType.Present = true
			err = wgDecode(raw, &out.Policy.ExpiryType.Value)
		case "expiry_days":
			out.Policy.ExpiryDays.Present = true
			out.Policy.ExpiryDays.Value, err = wgNullableInt(raw)
		case "tiered_speed":
			if wgNull(raw) {
				out.TieredSpeed = &wgservice.TieredSpeedInput{Enabled: false}
			} else {
				var ts wgservice.TieredSpeedInput
				err = wgDecode(raw, &ts)
				if err == nil {
					out.TieredSpeed = &ts
				}
			}
		case "expiry_date":
			out.Policy.ExpiryAt.Present = true
			if !wgNull(raw) {
				var text string
				err = wgDecode(raw, &text)
				if err == nil {
					t, e := time.Parse(time.RFC3339Nano, text)
					err = e
					out.Policy.ExpiryAt.Value = &t
				}
			}
		default:
			return wgservice.ChangeInput{}, ErrInvalid
		}
		if errors.Is(err, errL2TPAt) {
			return wgservice.ChangeInput{}, err
		}
		if err != nil {
			return wgservice.ChangeInput{}, ErrInvalid
		}
	}

	check := users.Change{OperationID: "11111111-1111-4111-8111-111111111111", Username: out.Username, Note: out.Note, Tags: out.Tags, Active: out.Active, Policy: out.Policy, Credentials: out.Credentials()}
	if out.NodeIDs.Present {
		check.NodeIDs = users.Field[[]string]{Present: true}
		for i := range out.NodeIDs.Value {
			check.NodeIDs.Value = append(check.NodeIDs.Value, fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1))
		}
	}
	if out.TieredSpeed == nil || out.Username.Present || out.Note.Present || out.Tags.Present || out.Active.Present || out.NodeIDs.Present || out.Policy.VolumeBytes.Present || out.Policy.SpeedKbps.Present || out.Policy.MaxConnections.Present || out.Policy.ConnectionMode.Present || out.Policy.OpenVPNEnabled.Present || out.Policy.WireGuardEnabled.Present || out.Policy.AnyConnectEnabled.Present || out.Policy.L2TPEnabled.Present || out.Policy.ExpiryType.Present || out.Policy.ExpiryDays.Present || out.Policy.ExpiryAt.Present || len(out.Credentials()) > 0 {
		if _, _, err := users.CanonicalChange(check); err != nil {
			return wgservice.ChangeInput{}, ErrInvalid
		}
	}
	return out, nil
}

func wgCreateInput(p wgservice.ChangeInput) (wgservice.CreateInput, error) {
	if !p.Username.Present || !p.NodeIDs.Present {
		return wgservice.CreateInput{}, ErrInvalid
	}
	in := wgservice.CreateInput{Username: p.Username.Value, Note: p.Note.Value, Tags: p.Tags.Value, Active: true, NodeIDs: p.NodeIDs.Value, Policy: users.Policy{WireGuardDevices: 1, ConnectionMode: "strict", ExpiryType: "none"}}
	if p.Active.Present {
		in.Active = p.Active.Value
	}
	q := p.Policy
	if q.VolumeBytes.Present {
		in.Policy.VolumeBytes = q.VolumeBytes.Value
	}
	if q.SpeedKbps.Present {
		in.Policy.SpeedKbps = q.SpeedKbps.Value
	}
	if q.MaxConnections.Present {
		in.Policy.MaxConnections = q.MaxConnections.Value
	}
	if q.ConnectionMode.Present {
		in.Policy.ConnectionMode = q.ConnectionMode.Value
	}
	if q.ExpiryType.Present {
		in.Policy.ExpiryType = q.ExpiryType.Value
	}
	if q.ExpiryDays.Present {
		in.Policy.ExpiryDays = q.ExpiryDays.Value
	}
	if q.ExpiryAt.Present {
		in.Policy.ExpiryAt = q.ExpiryAt.Value
	}
	in.Policy.OpenVPNEnabled = q.OpenVPNEnabled.Value
	in.Policy.WireGuardEnabled = q.WireGuardEnabled.Value
	in.Policy.AnyConnectEnabled = q.AnyConnectEnabled.Value
	in.Policy.L2TPEnabled = q.L2TPEnabled.Value
	in.OpenVPNPassword = append([]byte(nil), p.OpenVPNPassword...)
	in.AnyConnectPassword = append([]byte(nil), p.AnyConnectPassword...)
	in.L2TPPassword = append([]byte(nil), p.L2TPPassword...)
	in.TieredSpeed = p.TieredSpeed
	return in, nil
}

var errL2TPAt = errors.New("l2tp password starts with @")

const l2tpAtDetail = "L2TP password cannot start with @"

func wgCredential(raw json.RawMessage, accept func([]byte) bool) ([]byte, error) {
	if wgNull(raw) {
		return nil, nil
	}
	var text string
	if err := wgDecode(raw, &text); err != nil {
		return nil, ErrInvalid
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	plain := []byte(text)
	if !accept(plain) {
		clear(plain)
		return nil, ErrInvalid
	}
	return plain, nil
}

func wgRekeyBody(body map[string]json.RawMessage) (node, gen, revision int64, err error) {
	if len(body) != 3 {
		return 0, 0, 0, ErrInvalid
	}
	node, err = wgInt(body["node_id"])
	if err != nil || node < 1 || node > 9007199254740991 {
		return 0, 0, 0, ErrInvalid
	}
	gen, err = wgInt(body["expected_generation"])
	if err != nil || gen < 1 {
		return 0, 0, 0, ErrInvalid
	}
	revision, err = wgInt(body["expected_peer_revision"])
	if err != nil || revision < 1 {
		return 0, 0, 0, ErrInvalid
	}
	return node, gen, revision, nil
}

func (h *wireGuardUsersHandler) publicUsers(ctx context.Context, hash [32]byte, accounts []users.Account) ([]wgUserDTO, error) {
	if len(accounts) > 200 {
		return nil, wgservice.ErrStorage
	}
	var nodes []string
	for _, a := range accounts {
		if len(a.NodeIDs) > 50 {
			return nil, wgservice.ErrStorage
		}
		nodes = append(nodes, a.NodeIDs...)
	}
	mapping, err := h.service.PublicNodeIDs(ctx, hash, nodes)
	if err != nil {
		return nil, err
	}
	out, err := wgPublicUsers(accounts, mapping)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	projections, err := h.service.ProjectUsers(ctx, hash, ids)
	if err != nil {
		return nil, err
	}
	for i := range out {
		p, ok := projections[out[i].ID]
		if !ok {
			return nil, wgservice.ErrStorage
		}
		out[i].WireGuardUsage = p.Usage
		out[i].WireGuardSync = p.Sync
		out[i].WireGuardPolicy = p.PolicyForRevision(out[i].Revision)
	}
	states, err := h.service.LocationSync(ctx, hash, ids)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if state := states[out[i].ID]; state != "" {
			out[i].LocationSync = state
		}
	}
	if tiered, err := h.service.TieredSpeedStates(ctx, hash, accounts); err == nil {
		for i := range out {
			if st := tiered[out[i].ID]; st != nil {
				out[i].TieredSpeed = st
			}
		}
	}
	return out, nil
}

func wgPublicUsers(accounts []users.Account, mapping map[string]int64) ([]wgUserDTO, error) {
	if len(accounts) > 200 {
		return nil, wgservice.ErrStorage
	}
	out := make([]wgUserDTO, 0, len(accounts))
	for _, a := range accounts {
		if a.ID < 1 || a.ID > 9007199254740991 || a.Revision < 1 || a.Revision > 9007199254740991 || len(a.NodeIDs) > 50 {
			return nil, wgservice.ErrStorage
		}
		public := make([]int64, 0, len(a.NodeIDs))
		for _, node := range a.NodeIDs {
			id, ok := mapping[node]
			if !ok || id < 1 || id > 9007199254740991 {
				return nil, wgservice.ErrStorage
			}
			public = append(public, id)
		}
		sort.Slice(public, func(i, j int) bool { return public[i] < public[j] })
		tags := append([]string{}, a.Tags...)
		p := a.Policy
		out = append(out, wgUserDTO{WireGuardUsage: wgservice.WireGuardUsage{State: "unknown"}, WireGuardSync: []wgservice.WireGuardSync{}, ID: a.ID, Username: a.Username, Note: a.Note, Tags: tags, OpenVPN: p.OpenVPNEnabled, WireGuard: p.WireGuardEnabled, AnyConnect: p.AnyConnectEnabled, L2TP: p.L2TPEnabled, Volume: p.VolumeBytes, Speed: p.SpeedKbps, Connections: p.MaxConnections, Devices: p.WireGuardDevices, ConnectionMode: p.ConnectionMode, ExpiryType: p.ExpiryType, ExpiryDays: p.ExpiryDays, ExpiryAt: p.ExpiryAt, Active: a.Active, NodeIDs: public, Revision: a.Revision, Deleted: a.Deleted, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt})
	}
	return out, nil
}

func classifiedUserFailure(err error) bool {
	return errors.Is(err, wgservice.ErrUnauthorized) || errors.Is(err, wgservice.ErrForbidden) || errors.Is(err, wgservice.ErrNotFound) || errors.Is(err, wgservice.ErrInvalid) || errors.Is(err, wgservice.ErrConflict) || errors.Is(err, wgservice.ErrExhausted) || errors.Is(err, wgservice.ErrNotReady) || errors.Is(err, wgservice.ErrUnsupportedPolicy) || errors.Is(err, wgservice.ErrResellerLimit) || errors.Is(err, wgservice.ErrClosed)
}

func (h *wireGuardUsersHandler) savedAccount(parent context.Context, hash [32]byte, account users.Account) ([]wgUserDTO, error) {
	base := context.Background()
	if parent.Err() == nil {
		base = parent
	}
	ctx, cancel := context.WithTimeout(base, wgUsersReadBudget)
	defer cancel()
	mapping, err := h.service.PublicNodeIDs(ctx, hash, account.NodeIDs)
	if err != nil {
		return nil, err
	}
	return wgPublicUsers([]users.Account{account}, mapping)
}

func (h *wireGuardUsersHandler) respondAccount(w http.ResponseWriter, ctx context.Context, hash [32]byte, a users.Account, status int, write, replay bool) {
	dtos, err := h.publicUsers(ctx, hash, []users.Account{a})
	if err != nil && write && !classifiedUserFailure(err) {
		dtos, err = h.savedAccount(ctx, hash, a)
	}
	if err != nil {
		if write && !classifiedUserFailure(err) {
			writeWGUsersReadBack(w, err)
			return
		}
		writeWGUsersFailure(w, err)
		return
	}
	if !write && ctx.Err() != nil {
		writeWGUsersFailure(w, ctx.Err())
		return
	}
	w.Header().Set("ETag", `"`+strconv.FormatInt(a.Revision, 10)+`"`)
	if status == 201 {
		w.Header().Set("Location", wgUsersPrefix+"/"+strconv.FormatInt(a.ID, 10))
	}
	if write {
		writeJSON(w, status, wgUserWriteDTO{wgUserDTO: dtos[0], Accepted: true, Replay: replay, DesiredRevision: a.Revision})
		return
	}
	writeJSON(w, status, dtos[0])
}

func writeWGUsersFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wgservice.ErrUnauthorized):
		writeError(w, 401, "authentication required")
	case errors.Is(err, wgservice.ErrForbidden):
		writeError(w, 403, "role is not permitted")
	case errors.Is(err, wgservice.ErrNotFound):
		writeError(w, 404, "user or node not found")
	case errors.Is(err, wgservice.ErrResellerLimit):
		writeError(w, 409, "reseller limit reached")
	case errors.Is(err, wgservice.ErrExhausted):
		writeError(w, 409, "address pool exhausted")
	case errors.Is(err, wgservice.ErrNameTaken):
		writeError(w, 409, "username already exists")
	case errors.Is(err, wgservice.ErrConflict), errors.Is(err, wgservice.ErrNotReady):
		writeError(w, 409, "user operation conflicts; refresh current state")
	case errors.Is(err, wgservice.ErrUnsupportedPolicy):
		writeError(w, 422, "requested user policy is not implemented")
	case errors.Is(err, wgservice.ErrInvalid):
		writeError(w, 400, "invalid user request")
	case errors.Is(err, context.DeadlineExceeded):
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "user request timed out; retry")
	case errors.Is(err, context.Canceled):
		writeError(w, 503, "user request canceled; retry")
	case errors.Is(err, wgservice.ErrStorage):
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "user storage failed")
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "user storage failed")
	}
}

func writeWGUsersReadBack(w http.ResponseWriter, err error) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		writeWGUsersFailure(w, err)
		return
	}
	w.Header().Set("Retry-After", "1")
	writeError(w, 503, "saved user could not be read back; refresh")
}
