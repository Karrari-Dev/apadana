package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/wgservice"
)

var errSubscriptionQuery = errors.New("invalid subscription query")

type subscriptionHandler struct {
	service      *wgservice.Service
	origin       string
	slots        chan struct{}
	publish      func(context.Context, int64, string) (string, string, error)
	look         func() map[string]any
	logo         func() ([]byte, string, bool)
	resellerLook func(context.Context) (map[string]any, bool)
}

func SetSubscriptionPublisher(handler http.Handler, publish func(context.Context, int64, string) (string, string, error)) {
	if settings, ok := handler.(*subscriptionHandler); ok {
		settings.publish = publish
	}
}

func SetSubscriptionAppearance(handler http.Handler, look func() map[string]any) {
	if settings, ok := handler.(*subscriptionHandler); ok {
		settings.look = look
	}
}

func SetSubscriptionResellerLook(handler http.Handler, look func(context.Context) (map[string]any, bool)) {
	if settings, ok := handler.(*subscriptionHandler); ok {
		settings.resellerLook = look
	}
}

func SetSubscriptionLogo(handler http.Handler, logo func() ([]byte, string, bool)) {
	if settings, ok := handler.(*subscriptionHandler); ok {
		settings.logo = logo
	}
}

func NewSubscriptionHandler(service *wgservice.Service, origin string) (http.Handler, error) {
	canonical, err := canonicalOrigin(origin)
	if service == nil || err != nil {
		return nil, ErrInvalid
	}
	return &subscriptionHandler{service: service, origin: canonical, slots: make(chan struct{}, 16)}, nil
}

func (h *subscriptionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	kind, id, token, ok := subscriptionRoute(r.URL.Path, r.URL.RawPath)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	allow := "GET"
	if kind == "regenerate" {
		allow = "POST"
	}
	if (kind == "regenerate" && r.Method != http.MethodPost) || (kind != "regenerate" && r.Method != http.MethodGet) {
		w.Header().Set("Allow", allow)
		writeError(w, 405, "method not allowed")
		return
	}
	nodeID, nodeSet, requestedTransport, err := subscriptionNodeQuery(kind, r.URL.RawQuery)
	if err != nil {
		writeError(w, 404, "not found")
		return
	}
	if h == nil || !transportPermitted(r, h.origin) || !wgNoBody(r) {
		writeError(w, 400, "unexpected request")
		return
	}
	admin := kind == "link" || kind == "regenerate"
	var proof sessionProof
	if admin {
		scope := "users.read"
		if kind == "regenerate" {
			scope = "users.write"
		}
		var accepted bool
		proof, accepted = serviceProof(w, r, h.origin, scope, kind == "regenerate")
		if !accepted {
			return
		}
		defer clear(proof.raw[:])
	} else if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, h.origin, false) {
		writeError(w, 403, "origin rejected")
		return
	}
	if h.service == nil || h.slots == nil {
		writeError(w, 503, "subscription unavailable")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "subscription busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	switch kind {
	case "link", "regenerate":
		link, err := h.service.SubscriptionLink(ctx, proof.hash, id, kind == "regenerate")
		if err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		body, err := newSubscriptionLink(ctx, h.origin, link, h.publish)
		if err != nil {
			writeError(w, 503, "subscription unavailable")
			return
		}
		writeSubscriptionJSON(w, 200, body)
	case "portal":
		page, err := h.service.SubscriptionPage(ctx, token)
		if err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		body := newSubscriptionPortal(page)
		h.applyPortalAppearance(ctx, page.OwnerID, &body)
		writeSubscriptionJSON(w, 200, body)
	case "openvpn":
		file, err := h.service.SubscriptionOpenVPNTransport(ctx, token, nodeID, nodeSet, requestedTransport)
		if err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		writeSubscriptionJSON(w, 200, newSubscriptionFile(file))
	case "wireguard":
		file, err := h.service.SubscriptionWireGuard(ctx, token, nodeID, nodeSet)
		if err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		writeSubscriptionJSON(w, 200, newSubscriptionWireGuard(file))
	case "anyconnect":
		file, err := h.service.SubscriptionAnyConnect(ctx, token, nodeID, nodeSet)
		if err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		writeSubscriptionJSON(w, 200, newSubscriptionAnyConnect(file))
	case "l2tp":
		file, err := h.service.SubscriptionL2TP(ctx, token, nodeID, nodeSet)
		if err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		writeSubscriptionJSON(w, 200, newSubscriptionL2TP(file))
	case "logo":
		if _, err := h.service.SubscriptionPage(ctx, token); err != nil {
			writeSubscriptionFailure(w, err)
			return
		}
		if h.logo == nil {
			writeError(w, 404, "not found")
			return
		}
		body, _, ok := h.logo()
		if !ok || len(body) == 0 {
			writeError(w, 404, "not found")
			return
		}
		kind := "image/png"
		if len(body) >= 3 && body[0] == 0xff {
			kind = "image/jpeg"
		}
		if len(body) >= 12 && string(body[:4]) == "RIFF" && string(body[8:12]) == "WEBP" {
			kind = "image/webp"
		}
		w.Header().Set("Content-Type", kind)
		w.WriteHeader(200)
		_, _ = w.Write(body)
	default:
		writeError(w, 404, "not found")
	}
}

func subscriptionRoute(path, rawPath string) (kind string, id int64, token string, ok bool) {
	if rawPath != "" || len(path) > 256 {
		return "", 0, "", false
	}
	switch {
	case strings.HasPrefix(path, "/api/v1/users/"):
		tail := strings.TrimPrefix(path, "/api/v1/users/")
		kind = "link"
		if strings.HasSuffix(tail, "/subscription/regenerate") {
			tail = strings.TrimSuffix(tail, "/subscription/regenerate")
			kind = "regenerate"
		} else if strings.HasSuffix(tail, "/subscription") {
			tail = strings.TrimSuffix(tail, "/subscription")
		} else {
			return "", 0, "", false
		}
		if strings.Contains(tail, "/") {
			return "", 0, "", false
		}
		id, ok = exportPublicID(tail)
		return kind, id, "", ok
	case strings.HasPrefix(path, "/api/v1/sub/"):
		rest := strings.TrimPrefix(path, "/api/v1/sub/")
		switch {
		case strings.HasSuffix(rest, "/brand/logo"):
			kind, rest = "logo", strings.TrimSuffix(rest, "/brand/logo")
		case strings.HasSuffix(rest, "/openvpn"):
			kind, rest = "openvpn", strings.TrimSuffix(rest, "/openvpn")
		case strings.HasSuffix(rest, "/wireguard"):
			kind, rest = "wireguard", strings.TrimSuffix(rest, "/wireguard")
		case strings.HasSuffix(rest, "/anyconnect"):
			kind, rest = "anyconnect", strings.TrimSuffix(rest, "/anyconnect")
		case strings.HasSuffix(rest, "/l2tp"):
			kind, rest = "l2tp", strings.TrimSuffix(rest, "/l2tp")
		default:
			kind = "portal"
		}
		if strings.Contains(rest, "/") || !subscriptionToken(rest) {
			return "", 0, "", false
		}
		return kind, 0, rest, true
	default:
		return "", 0, "", false
	}
}

func subscriptionToken(text string) bool {
	if len(text) != 64 {
		return false
	}
	var zero byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		zero |= c ^ '0'
	}
	return zero != 0
}

func subscriptionNodeQuery(kind, raw string) (int64, bool, string, error) {
	if kind == "logo" {
		if raw == "" {
			return 0, false, "", nil
		}
		query, err := url.ParseQuery(raw)
		if err != nil || len(query) != 1 || len(query["v"]) != 1 {
			return 0, false, "", errSubscriptionQuery
		}
		value := query["v"][0]
		if value == "" || len(value) > 64 || strings.ContainsAny(value, "/\\") {
			return 0, false, "", errSubscriptionQuery
		}
		return 0, false, "", nil
	}
	if kind != "openvpn" && kind != "wireguard" && kind != "anyconnect" && kind != "l2tp" {
		if raw != "" {
			return 0, false, "", errSubscriptionQuery
		}
		return 0, false, "", nil
	}
	if raw == "" {
		return 0, false, "", nil
	}
	query, err := url.ParseQuery(raw)
	if err != nil {
		return 0, false, "", errSubscriptionQuery
	}
	var id int64
	nodeSet := false
	transport := ""
	for k, vals := range query {
		if len(vals) != 1 {
			return 0, false, "", errSubscriptionQuery
		}
		switch k {
		case "node_id":
			parsed, ok := exportPublicID(vals[0])
			if !ok {
				return 0, false, "", errSubscriptionQuery
			}
			id, nodeSet = parsed, true
		case "transport":
			if kind != "openvpn" {
				return 0, false, "", errSubscriptionQuery
			}
			v := strings.ToLower(strings.TrimSpace(vals[0]))
			if v != "udp" && v != "tcp" {
				return 0, false, "", errSubscriptionQuery
			}
			transport = v
		default:
			return 0, false, "", errSubscriptionQuery
		}
	}
	return id, nodeSet, transport, nil
}

type subscriptionLinkDTO struct {
	Token string `json:"token"`
	Path  string `json:"path"`
	URL   string `json:"url"`
}

func (subscriptionLinkDTO) String() string { return "subscription-link" }

func newSubscriptionLink(ctx context.Context, origin string, link wgservice.SubscriptionLink, publish func(context.Context, int64, string) (string, string, error)) (subscriptionLinkDTO, error) {
	if !subscriptionToken(link.Token) || link.Path != "/sub/"+link.Token || strings.Contains(origin, "/sub/") {
		return subscriptionLinkDTO{}, errSubscriptionQuery
	}
	path := link.Path
	raw := origin + link.Path
	if publish != nil {
		nextPath, nextURL, err := publish(ctx, link.OwnerID, link.Token)
		if err != nil {
			return subscriptionLinkDTO{}, err
		}
		if panelsettings.AcceptPublicLink(link.Token, nextPath, nextURL) || panelsettings.AcceptResellerLink(link.Token, nextPath, nextURL) {
			path, raw = nextPath, nextURL
		}
	}
	return subscriptionLinkDTO{Token: link.Token, Path: path, URL: raw}, nil
}

type subscriptionPlatforms struct {
	IOS     string          `json:"ios"`
	Android string          `json:"android"`
	Windows string          `json:"windows"`
	MacOS   string          `json:"macos"`
	Linux   string          `json:"linux"`
	Hidden  map[string]bool `json:"hidden,omitempty"`
}

type subscriptionPortalDTO struct {
	Username         string                    `json:"username"`
	Status           string                    `json:"status"`
	StatusReason     string                    `json:"status_reason"`
	StatusLabel      string                    `json:"status_label"`
	TrafficUsed      int64                     `json:"traffic_used_bytes"`
	TrafficRx        int64                     `json:"traffic_rx_bytes"`
	TrafficTx        int64                     `json:"traffic_tx_bytes"`
	TrafficLimit     *int64                    `json:"traffic_limit_bytes"`
	TrafficLabel     string                    `json:"traffic_label"`
	ExpiryLabel      string                    `json:"expiry_label"`
	NodeID           int64                     `json:"node_id"`
	NodeName         string                    `json:"node_name"`
	Nodes            []subscriptionNodeDTO     `json:"nodes"`
	Protocols        []subscriptionProtocolDTO `json:"protocols"`
	DownloadsAllowed bool                      `json:"downloads_allowed"`
	Online           bool                      `json:"is_online"`
	ActiveSessions   int                       `json:"active_sessions"`
	OnlineProtocols  []string                  `json:"online_protocols"`
	LastOnlineAt     *string                   `json:"last_online_at"`
	LastOnlineLabel  string                    `json:"last_online_label"`
	ExpiryAt         *string                   `json:"expiry_at"`
	ExpiryDaysLeft   *int                      `json:"expiry_days_left"`
	Brand            subscriptionBrandDTO      `json:"brand"`
	Theme            map[string]any            `json:"theme"`
	Apps             subscriptionAppsDTO       `json:"apps"`
}

type subscriptionNodeDTO struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	Address          string `json:"server_address"`
	OpenVPNTransport string `json:"openvpn_transport,omitempty"`
}

type subscriptionProtocolDTO struct {
	Protocol            string  `json:"protocol"`
	Label               string  `json:"label"`
	Enabled             bool    `json:"enabled"`
	Filename            string  `json:"filename"`
	Downloadable        bool    `json:"downloadable"`
	Online              bool    `json:"online"`
	ActiveSessions      int     `json:"active_sessions"`
	ConnectedSince      *string `json:"connected_since"`
	ConnectedSinceLabel *string `json:"connected_since_label"`
	LastSeenAt          *string `json:"last_seen_at"`
	LastSeenLabel       string  `json:"last_seen_label"`
}

type subscriptionBrandDTO struct {
	Name    string `json:"name"`
	Welcome string `json:"welcome_text"`
	Support string `json:"support_contact"`
	Channel string `json:"channel_url"`
	HasLogo bool   `json:"has_logo"`
	LogoRev string `json:"logo_rev"`
}

type subscriptionAppsDTO struct {
	OpenVPN    subscriptionPlatforms `json:"openvpn"`
	WireGuard  subscriptionPlatforms `json:"wireguard"`
	AnyConnect subscriptionPlatforms `json:"anyconnect"`
	L2TP       subscriptionPlatforms `json:"l2tp"`
}

func (subscriptionPortalDTO) String() string { return "subscription-portal" }

func applyAppearance(body *subscriptionPortalDTO, look func() map[string]any) {
	if look == nil || body == nil {
		return
	}
	view := look()
	brand, _ := view["brand"].(map[string]any)
	body.Brand.Name, _ = brand["name"].(string)
	body.Brand.Welcome, _ = brand["welcome_text"].(string)
	body.Brand.Support, _ = brand["support_contact"].(string)
	body.Brand.Channel, _ = brand["channel_url"].(string)
	body.Brand.LogoRev, _ = brand["logo_rev"].(string)
	body.Brand.HasLogo, _ = brand["has_logo"].(bool)
	body.Theme, _ = view["theme"].(map[string]any)
	apps, _ := view["apps"].(map[string]any)
	body.Apps.OpenVPN = platformLinks(apps["openvpn"])
	body.Apps.WireGuard = platformLinks(apps["wireguard"])
	body.Apps.AnyConnect = platformLinks(apps["anyconnect"])
	body.Apps.L2TP = platformLinks(apps["l2tp"])
}

func platformLinks(value any) subscriptionPlatforms {
	row, _ := value.(map[string]any)
	hidden, _ := row["hidden"].(map[string]bool)
	text := func(key string) string {
		if hidden[key] {
			return ""
		}
		item, _ := row[key].(string)
		return item
	}
	return subscriptionPlatforms{IOS: text("ios"), Android: text("android"), Windows: text("windows"), MacOS: text("macos"), Linux: text("linux"), Hidden: hidden}
}

func newSubscriptionPortal(page wgservice.SubscriptionPage) subscriptionPortalDTO {
	if page.Status == "" {
		return subscriptionPortalDTO{
			Username: page.Username, Status: "active", StatusReason: "active", StatusLabel: "Active", NodeID: page.NodeID, NodeName: page.NodeName,
			Nodes:            []subscriptionNodeDTO{{ID: page.NodeID, Name: page.NodeName, Address: page.Address}},
			Protocols:        []subscriptionProtocolDTO{{Protocol: "openvpn", Label: "OpenVPN", Enabled: true, Filename: "client.ovpn", Downloadable: true}},
			DownloadsAllowed: true, OnlineProtocols: []string{},
		}
	}
	nodes := make([]subscriptionNodeDTO, 0, len(page.Nodes))
	for _, node := range page.Nodes {
		nodes = append(nodes, subscriptionNodeDTO{ID: node.ID, Name: node.Name, Address: node.Address, OpenVPNTransport: node.OpenVPNTransport})
	}
	protocols := make([]subscriptionProtocolDTO, 0, len(page.Protocols))
	for _, item := range page.Protocols {
		protocols = append(protocols, subscriptionProtocolDTO{
			Protocol: item.Protocol, Label: item.Label, Enabled: true, Filename: item.Filename,
			Downloadable: item.Downloadable, Online: item.Online, ActiveSessions: item.Sessions,
			ConnectedSince: stamp(item.Connected), LastSeenAt: stamp(item.Seen), LastSeenLabel: "",
		})
	}
	online := page.OnlineProtocols
	if online == nil {
		online = []string{}
	}
	return subscriptionPortalDTO{
		Username: page.Username, Status: page.Status, StatusReason: page.Reason, StatusLabel: portalStatusLabel(page.Status),
		TrafficUsed: page.Used, TrafficRx: page.Rx, TrafficTx: page.Tx, TrafficLimit: page.Limit,
		NodeID: page.NodeID, NodeName: page.NodeName, Nodes: nodes, Protocols: protocols,
		DownloadsAllowed: page.Downloads, Online: page.Online, ActiveSessions: page.Sessions,
		OnlineProtocols: online, LastOnlineAt: stamp(page.LastOnline), ExpiryAt: stamp(page.Expiry), ExpiryDaysLeft: page.Days,
	}
}

func portalStatusLabel(status string) string {
	switch status {
	case "pending":
		return "Pending"
	case "disabled":
		return "Disabled"
	case "expired":
		return "Expired"
	default:
		return "Active"
	}
}

func stamp(value *time.Time) *string {
	if value == nil {
		return nil
	}
	text := value.UTC().Format(time.RFC3339)
	return &text
}

type subscriptionFileDTO struct {
	Username string `json:"username"`
	NodeID   int64  `json:"node_id"`
	Filename string `json:"filename"`
	Content  string `json:"content"`
	Password string `json:"password"`
}

func (subscriptionFileDTO) String() string { return "subscription-file" }

func newSubscriptionFile(file wgservice.OpenVPNSubscription) subscriptionFileDTO {
	return subscriptionFileDTO{Username: file.Username, NodeID: file.NodeID, Filename: file.Filename, Content: file.Content, Password: file.Password}
}

type subscriptionWireGuardProfileDTO struct {
	Filename  string `json:"filename"`
	Content   string `json:"content"`
	QRPayload string `json:"qr_payload"`
}

type subscriptionWireGuardDTO struct {
	Username string                            `json:"username"`
	NodeID   int64                             `json:"node_id"`
	Filename string                            `json:"filename"`
	Content  string                            `json:"content"`
	QR       string                            `json:"qr_payload"`
	Profiles []subscriptionWireGuardProfileDTO `json:"profiles,omitempty"`
}

func (subscriptionWireGuardDTO) String() string { return "subscription-file" }

func newSubscriptionWireGuard(file wgservice.ExportResult) subscriptionWireGuardDTO {
	profiles := make([]subscriptionWireGuardProfileDTO, 0, len(file.Profiles))
	for _, profile := range file.Profiles {
		profiles = append(profiles, subscriptionWireGuardProfileDTO{Filename: profile.Filename, Content: profile.Content, QRPayload: profile.QRPayload})
	}
	return subscriptionWireGuardDTO{Username: file.Username, NodeID: file.NodeID, Filename: file.Filename, Content: file.Content, QR: file.QRPayload, Profiles: profiles}
}

type subscriptionAnyConnectDTO struct {
	Username string `json:"username"`
	NodeID   int64  `json:"node_id"`
	Server   string `json:"server"`
	Password string `json:"password"`
	Profile  string `json:"profile"`
	Config   string `json:"config"`
	Filename string `json:"filename"`
}

func (subscriptionAnyConnectDTO) String() string { return "subscription-file" }

func newSubscriptionAnyConnect(file wgservice.AnyConnectExport) subscriptionAnyConnectDTO {
	return subscriptionAnyConnectDTO{Username: file.Username, NodeID: file.NodeID, Server: file.Server, Password: file.Password, Profile: file.Profile, Config: file.Config, Filename: file.Filename}
}

type subscriptionL2TPDTO struct {
	Username string `json:"username"`
	NodeID   int64  `json:"node_id"`
	Server   string `json:"server"`
	Password string `json:"password"`
	IpsecPSK string `json:"ipsec_psk"`
	Config   string `json:"config"`
	Filename string `json:"filename"`
}

func (subscriptionL2TPDTO) String() string { return "subscription-file" }

func newSubscriptionL2TP(file wgservice.L2TPExport) subscriptionL2TPDTO {
	return subscriptionL2TPDTO{Username: file.Username, NodeID: file.NodeID, Server: file.Server, Password: file.Password, IpsecPSK: file.IpsecPSK, Config: file.Config, Filename: file.Filename}
}

func encodeSubscription(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeSubscriptionJSON(w http.ResponseWriter, status int, value any) {
	body, err := encodeSubscription(value)
	if err != nil {
		writeError(w, 503, "subscription unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeSubscriptionFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wgservice.ErrUnauthorized):
		writeError(w, 401, "authentication required")
	case errors.Is(err, wgservice.ErrClosed):
		writeError(w, 403, "subscription is not active")
	case errors.Is(err, wgservice.ErrForbidden):
		writeError(w, 403, "role is not permitted")
	case errors.Is(err, wgservice.ErrNotFound):
		writeError(w, 404, "not found")
	case errors.Is(err, wgservice.ErrInvalid):
		writeError(w, 400, "invalid subscription request")
	case errors.Is(err, wgservice.ErrNotReady):
		writeError(w, 409, "configuration has not been applied")
	case errors.Is(err, wgservice.ErrConflict):
		writeError(w, 409, "subscription changed; retry")
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "subscription unavailable")
	}
}
