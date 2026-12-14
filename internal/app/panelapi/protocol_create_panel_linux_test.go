//go:build linux

package panelapi

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPanelUserCreatesWithoutWireGuard(t *testing.T) {
	if os.Getenv("APADANA_L2TP_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel create test needs root")
	}
	if strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-panel"))) != "active" || panelBound("tcp", 443, "0A") {
		t.Fatal("the panel was not ready")
	}
	cfg := panelSpeedConfig(t)
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	before := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	cases := []struct {
		name    string
		payload string
		table   string
		cisco   bool
		l2tp    bool
	}{
		{name: "ciscoone", payload: `{"username":"ciscoone","wireguard_enabled":false,"openvpn_enabled":false,"anyconnect_enabled":true,"l2tp_ipsec_enabled":false,"node_ids":[1],"is_active":true}`, table: "ocserv_accounts", cisco: true},
		{name: "l2tpone", payload: `{"username":"l2tpone","wireguard_enabled":false,"openvpn_enabled":false,"anyconnect_enabled":false,"l2tp_ipsec_enabled":true,"node_ids":[1],"is_active":true}`, table: "l2tp_accounts", l2tp: true},
	}
	created := map[string]panelCreated{}
	t.Cleanup(func() {
		for name, row := range created {
			panelRemoveUser(t, cfg, token, name, row)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == before && panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username IN ('ciscoone','l2tpone') AND NOT deleted") == "0" {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != before || panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username IN ('ciscoone','l2tpone') AND NOT deleted") != "0" {
			t.Error("a temporary user stayed on the server")
		}
		if panelBound("tcp", 443, "0A") {
			t.Error("a closed port was opened")
		}
	})
	for _, tc := range cases {
		if panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+tc.name+"' AND NOT deleted") != "0" {
			t.Fatal("the listener was not empty")
		}
		row := panelCreateProtocol(t, cfg, token, tc.name, tc.payload)
		created[tc.name] = row
		wire, cisco, l2tp := panelProtocolFlags(t, cfg, token, row.id)
		if wire || cisco != tc.cisco || l2tp != tc.l2tp {
			t.Fatal("the stored protocol ticks were wrong")
		}
		if panelSQL(t, cfg, "SELECT count(*) FROM user_wireguard_bindings b JOIN user_accounts a ON a.resource_id=b.user_resource_id WHERE a.username='"+tc.name+"' AND NOT a.deleted AND b.is_current") != "0" {
			t.Fatal("a wireguard peer was created")
		}
		if panelSQL(t, cfg, "SELECT count(*) FROM "+tc.table+" p JOIN user_accounts a ON a.resource_id=p.user_resource_id WHERE a.username='"+tc.name+"' AND NOT a.deleted") != "1" {
			t.Fatal("the selected protocol account was not stored")
		}
	}
}

func panelCreateProtocol(t *testing.T, cfg Config, token []byte, username, payload string) panelCreated {
	t.Helper()
	status, raw := panelRequest(t, cfg, "POST", "/api/v1/users", []byte(payload), token)
	if status != 201 {
		clear(raw)
		t.Fatalf("the test user was not created status=%d", status)
	}
	var body struct {
		ID       int64  `json:"id"`
		Revision int64  `json:"revision"`
		Username string `json:"username"`
	}
	err := json.Unmarshal(raw, &body)
	clear(raw)
	if err != nil || body.ID < 1 || body.Revision < 1 || body.Username != username {
		t.Fatal("the test user was not created")
	}
	return panelCreated{id: body.ID, revision: body.Revision}
}

func panelProtocolFlags(t *testing.T, cfg Config, token []byte, id int64) (bool, bool, bool) {
	t.Helper()
	status, raw := panelRequest(t, cfg, "GET", "/api/v1/users/"+jsonID(id), nil, token)
	if status != 200 {
		clear(raw)
		t.Fatalf("the stored user was not readable status=%d", status)
	}
	var body struct {
		WireGuard bool `json:"wireguard_enabled"`
		Cisco     bool `json:"anyconnect_enabled"`
		L2TP      bool `json:"l2tp_ipsec_enabled"`
	}
	err := json.Unmarshal(raw, &body)
	clear(raw)
	if err != nil {
		t.Fatal("the stored user was not readable")
	}
	return body.WireGuard, body.Cisco, body.L2TP
}

func jsonID(id int64) string {
	raw, _ := json.Marshal(id)
	return string(raw)
}
