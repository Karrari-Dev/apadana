package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/sessionview"
)

func TestPortalDecisionUsesTheAccount(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(48 * time.Hour)
	limit := int64(10)
	cases := []struct {
		name, status, reason             string
		active, hold, waiting, downloads bool
		used                             int64
		limit                            *int64
		expiry                           *time.Time
	}{
		{name: "open", status: "active", reason: "active", active: true, downloads: true},
		{name: "hold", status: "disabled", reason: "reseller_unavailable", active: true, hold: true},
		{name: "stopped", status: "disabled", reason: "user_disabled", active: false},
		{name: "traffic", status: "expired", reason: "traffic_expired", active: true, used: 10, limit: &limit},
		{name: "time", status: "expired", reason: "time_expired", active: true, expiry: &past},
		{name: "both", status: "expired", reason: "time_and_traffic_expired", active: true, used: 10, limit: &limit, expiry: &past},
		{name: "quota stopped", status: "expired", reason: "traffic_expired", active: false, used: 10, limit: &limit},
		{name: "time stopped", status: "expired", reason: "time_expired", active: false, expiry: &past},
		{name: "hold over expiry", status: "disabled", reason: "reseller_unavailable", active: false, hold: true, used: 10, limit: &limit},
		{name: "waiting", status: "pending", reason: "pending_first_connection", active: true, waiting: true, downloads: true, expiry: &future},
	}
	for _, tc := range cases {
		status, reason, _, downloads := portalDecision(tc.active, tc.hold, tc.used, tc.limit, tc.expiry, tc.waiting, now)
		if status != tc.status || reason != tc.reason || downloads != tc.downloads {
			t.Fatalf("%s became %s %s", tc.name, status, reason)
		}
	}
}

func TestPortalSeatsIgnoreQuietAndForeignSessions(t *testing.T) {
	account := users.Account{Username: "WGSubLink", ResourceID: "11111111-1111-4111-8111-111111111111"}
	rows := []sessionview.Row{
		{Protocol: "openvpn", Subject: account.ResourceID, IP: "203.0.113.9", Connected: 10},
		{Protocol: "openvpn", Subject: "other", IP: "203.0.113.10", Connected: 11},
		{Protocol: "wireguard", Subject: account.Username, Connected: 0},
		{Protocol: "l2tp_ipsec", Subject: account.Username, IP: "203.0.113.11", Connected: 12},
		{Protocol: "anyconnect", Subject: "other", Connected: 13},
	}
	seats := portalSeats(account, rows)
	if seats["openvpn"].sessions != 1 || seats["l2tp"].sessions != 1 || seats["wireguard"].sessions != 0 || seats["anyconnect"].sessions != 0 {
		t.Fatal("seats")
	}
	if seats["openvpn"].first != 10 || seats["l2tp"].last != 12 {
		t.Fatal("times")
	}
}
