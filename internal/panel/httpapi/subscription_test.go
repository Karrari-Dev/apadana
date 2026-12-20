package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestSubscriptionRouteRejectsTheSecretShape(t *testing.T) {
	h := &subscriptionHandler{service: &wgservice.Service{}, origin: "http://panel.example.test", slots: make(chan struct{}, 2)}
	cases := []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/api/v1/sub/not-a-token", 404},
		{http.MethodGet, "/api/v1/sub/" + strings.Repeat("0", 64), 404},
		{http.MethodGet, "/api/v1/sub/" + strings.Repeat("A", 64), 404},
		{http.MethodGet, "/api/v1/users/1/subscription", 401},
		{http.MethodPost, "/api/v1/users/1/subscription", 405},
		{http.MethodGet, "/api/v1/users/1/subscription/regenerate", 405},
		{http.MethodGet, "/api/v1/users/1/subscription?token=1", 404},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "http://panel.example.test"+tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status || strings.Contains(rec.Body.String(), "BEGIN") {
			t.Fatalf("subscription route status %d", rec.Code)
		}
	}
	if _, _, tr, err := subscriptionNodeQuery("openvpn", "node_id=1&transport=tcp"); err != nil || tr != "tcp" {
		t.Fatal("the openvpn transport query was rejected")
	}
	if _, _, _, err := subscriptionNodeQuery("openvpn", "node_id=1&transport=both"); err == nil {
		t.Fatal("invalid openvpn transport query was accepted")
	}
	if _, _, _, err := subscriptionNodeQuery("wireguard", "node_id=1&transport=tcp"); err == nil {
		t.Fatal("wireguard accepted transport query")
	}
	if _, _, _, err := subscriptionNodeQuery("openvpn", "node_id=1"); err != nil {
		t.Fatal("the node query was rejected")
	}
	if _, _, _, err := subscriptionNodeQuery("openvpn", "node_id=1&other=1"); err == nil {
		t.Fatal("an extra query was accepted")
	}
	if _, _, _, err := subscriptionNodeQuery("portal", "node_id=1"); err == nil {
		t.Fatal("the page accepted a query")
	}
	token := strings.Repeat("ab", 32)
	if kind, _, got, ok := subscriptionRoute("/api/v1/sub/"+token+"/wireguard", ""); !ok || kind != "wireguard" || got != token {
		t.Fatal("wireguard")
	}
	if kind, _, got, ok := subscriptionRoute("/api/v1/sub/"+token+"/anyconnect", ""); !ok || kind != "anyconnect" || got != token {
		t.Fatal("anyconnect")
	}
	if kind, _, got, ok := subscriptionRoute("/api/v1/sub/"+token+"/l2tp", ""); !ok || kind != "l2tp" || got != token {
		t.Fatal("l2tp")
	}
	if kind, _, got, ok := subscriptionRoute("/api/v1/sub/"+token+"/brand/logo", ""); !ok || kind != "logo" || got != token {
		t.Fatal("logo")
	}
	if _, _, _, err := subscriptionNodeQuery("wireguard", "node_id=1"); err != nil {
		t.Fatal("wireguard node")
	}
	if _, _, _, err := subscriptionNodeQuery("logo", "v=1"); err != nil {
		t.Fatal("logo revision")
	}
	if _, _, _, err := subscriptionNodeQuery("logo", "node_id=1"); err == nil {
		t.Fatal("logo accepted a node")
	}
}

func TestSubscriptionPortalOmitsTheClientSecret(t *testing.T) {
	body, err := encodeSubscription(newSubscriptionPortal(wgservice.SubscriptionPage{Username: "WGSubLink", NodeID: 1, NodeName: "Main", Address: "vpn.example.test"}))
	if err != nil {
		t.Fatal("the portal was not encoded")
	}
	text := string(body)
	if strings.Contains(text, "password") || strings.Contains(text, "BEGIN") || strings.Contains(text, `"is_online":true`) {
		t.Fatal("the portal included a client secret")
	}
	if !strings.Contains(text, `"protocol":"openvpn"`) || !strings.Contains(text, `"downloadable":true`) || !strings.Contains(text, `"server_address":"vpn.example.test"`) {
		t.Fatal("the portal did not offer the client file")
	}
	limit := int64(9)
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	accountPage, err := encodeSubscription(newSubscriptionPortal(wgservice.SubscriptionPage{
		Username: "WGSubLink", Status: "expired", Reason: "traffic_expired", Used: 9, Rx: 4, Tx: 5, Limit: &limit, Expiry: &when,
		NodeID: 1, NodeName: "Main", Address: "vpn.example.test",
		Nodes:     []wgservice.SubscriptionNode{{ID: 1, Name: "Main", Address: "vpn.example.test"}},
		Protocols: []wgservice.SubscriptionProtocol{{Protocol: "wireguard", Label: "WireGuard", Filename: "client.conf"}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	accountText := string(accountPage)
	if strings.Contains(accountText, "password") || !strings.Contains(accountText, `"status":"expired"`) || !strings.Contains(accountText, `"status_reason":"traffic_expired"`) || !strings.Contains(accountText, `"traffic_used_bytes":9`) || !strings.Contains(accountText, `"protocol":"wireguard"`) || !strings.Contains(accountText, `"downloads_allowed":false`) {
		t.Fatal("the account page was not encoded")
	}
	themedPage := newSubscriptionPortal(wgservice.SubscriptionPage{Username: "WGSubLink", Status: "active", Reason: "active"})
	applyAppearance(&themedPage, func() map[string]any {
		return map[string]any{"theme": map[string]any{"kind": "apadana-theme", "version": 1}, "brand": map[string]any{"name": "Shop", "has_logo": true, "logo_rev": "1"}, "apps": map[string]any{}}
	})
	themed, err := encodeSubscription(themedPage)
	if err != nil || !strings.Contains(string(themed), `"name":"Shop"`) || !strings.Contains(string(themed), `"kind":"apadana-theme"`) {
		t.Fatal("the subscription theme was not encoded")
	}
	file, err := encodeSubscription(newSubscriptionFile(wgservice.OpenVPNSubscription{Username: "client", NodeID: 1, Filename: "client.ovpn", Content: "<key>\n", Password: "x"}))
	if err != nil || !strings.Contains(string(file), "<key>") || strings.Contains(string(file), `\u003c`) {
		t.Fatal("the client file was rewritten")
	}
}

func TestHiddenSubscriptionPlatformDoesNotExposeSavedURL(t *testing.T) {
	row := platformLinks(map[string]any{
		"linux":  "https://example.test/stored",
		"ios":    "https://example.test/visible",
		"hidden": map[string]bool{"linux": true},
	})
	if row.Linux != "" || !row.Hidden["linux"] || row.IOS != "https://example.test/visible" {
		t.Fatal("public apps view exposed a hidden URL or lost a visible one")
	}
}
