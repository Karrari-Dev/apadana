package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
)

type usersStatsFixtureSource []wgservice.ObservedSession

func (s usersStatsFixtureSource) Current() []wgservice.ObservedSession { return s }

func TestUsersPGOwnerScopeBeforePagination(t *testing.T) {
	e := authDatabase(t)
	adminToken, _ := authSetup(t, e)
	var adminID int64
	if err := e.pool.QueryRow(e.ctx, "SELECT id FROM identity_admins WHERE role='admin'").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	fixtureReseller := func(username string) (int64, string) {
		t.Helper()
		var id int64
		if err := e.pool.QueryRow(e.ctx, `INSERT INTO identity_admins(username, password_hash, role, security_epoch, enabled, mfa_enabled)
			SELECT $1, password_hash, 'reseller', 1, true, false FROM identity_admins WHERE id=$2 RETURNING id`, username, adminID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := e.pool.Exec(e.ctx, "INSERT INTO resellers(id) VALUES ($1)", id); err != nil {
			t.Fatal(err)
		}
		raw := sha256.Sum256([]byte("ownership fixture " + username))
		digest := hashSession(raw)
		if _, err := e.pool.Exec(e.ctx, `INSERT INTO identity_sessions(token_hash, admin_id, security_epoch, created_at, expires_at)
			VALUES ($1, $2, 1, now(), now() + interval '1 hour')`, digest[:], id); err != nil {
			t.Fatal(err)
		}
		defer clear(raw[:])
		return id, base64.RawURLEncoding.EncodeToString(raw[:])
	}
	first, firstToken := fixtureReseller("FixtureShopA")
	second, _ := fixtureReseller("FixtureShopB")
	for _, fixture := range []struct {
		name  string
		owner int64
	}{{"admin_account", adminID}, {"shop_a_account", first}, {"shop_b_account", second}, {"shop_a_second", first}} {
		if _, err := e.pool.Exec(e.ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
			VALUES (gen_random_uuid(), $1, $2, '{}', '{"wireguard_devices":1,"connection_mode":"strict","expiry_type":"none"}',
				false, false, 1, '\x01', decode(repeat('ab', 32), 'hex'))`, fixture.name, fixture.owner); err != nil {
			t.Fatal(err)
		}
	}
	store, err := users.NewStore(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	wg, err := postgres.NewWireGuardStore(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := postgres.NewSecretStore(e.pool)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "99999999-9999-4999-8999-999999999999"
	seed := sha256.Sum256([]byte("ownership projection fixture"))
	box, err := secretbox.New(map[string][32]byte{keyID: seed}, keyID)
	clear(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	service, err := wgservice.New(wgservice.Config{Pool: e.pool, Identity: e.store, Users: store, WireGuard: wg, Secrets: secrets, Box: box, Interfaces: map[string]string{
		"11111111-1111-4111-8111-111111111111": "22222222-2222-4222-8222-222222222222",
	}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewWireGuardUsersHandler(service, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, query string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/users?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, req)
		return result
	}
	for _, tc := range []struct {
		query, token string
		name, owner  string
		total        int64
	}{
		{"limit=1", adminToken, "admin_account", "", 4},
		{"owner=mine&limit=1", adminToken, "admin_account", "", 1},
		{"owner=all&limit=1&offset=1", adminToken, "shop_a_account", "FixtureShopA", 4},
		{fmt.Sprintf("owner=%d&limit=1&offset=1", first), adminToken, "shop_a_second", "", 2},
		{fmt.Sprintf("owner=%d&limit=1", second), adminToken, "shop_b_account", "", 1},
		{"limit=1", firstToken, "shop_a_account", "", 2},
		{"owner=mine&limit=1&offset=1", firstToken, "shop_a_second", "", 2},
	} {
		result := call(tc.token, tc.query)
		var data wgUsersPageDTO
		if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &data) != nil || len(data.Items) != 1 {
			t.Fatalf("%s: invalid user page (%d) %s", tc.query, result.Code, result.Body.String())
		}
		if data.Total != tc.total || data.Items[0].Username != tc.name || data.Items[0].ResellerOwner != tc.owner {
			t.Errorf("%s unexpected scope projection: total=%d user=%s owner=%s", tc.query, data.Total, data.Items[0].Username, data.Items[0].ResellerOwner)
		}
		if tc.owner == "" && strings.Contains(result.Body.String(), "reseller_owner") {
			t.Errorf("%s emitted an unsolicited owner label", tc.query)
		}
	}
	for _, query := range []string{"owner=all", fmt.Sprintf("owner=%d", second), fmt.Sprintf("owner=%d", first)} {
		if got := call(firstToken, query); got.Code != 403 || strings.Contains(got.Body.String(), "FixtureShop") {
			t.Errorf("%s selected by a reseller yielded %d", query, got.Code)
		}
	}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO user_locations(id,node_id,name,is_main) VALUES(1,gen_random_uuid(),'panel fixture',true),(2,gen_random_uuid(),'fixture',false),(3,gen_random_uuid(),'stale fixture',false);
INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,last_heartbeat_at)
VALUES(2,'edge.example.test',22,'test','active','{openvpn,wireguard,anyconnect,l2tp}',now()),
(3,'stale.example.test',22,'test','active','{openvpn}',now()-interval '3 minutes');
UPDATE user_accounts SET active=true, policy=policy || '{"openvpn_enabled":true}' WHERE username IN ('admin_account','shop_a_account','shop_b_account');
INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
SELECT gen_random_uuid(), 'fixture_deleted', owner_id, '{}', policy, false, true, 1, '\x01', decode(repeat('ab', 32), 'hex') FROM user_accounts WHERE username='shop_a_account';
UPDATE user_accounts SET active=true, policy=policy || '{"expiry_type":"fixed","expiry_at":"2000-01-01T00:00:00Z"}' WHERE username='shop_a_second';
INSERT INTO remote_live_sessions(node_id,protocol,session_id,username,client_ip,connected_at,rx_bytes,tx_bytes)
SELECT 2,p,p||a.username,a.username,'192.0.2.1',now(),0,0 FROM user_accounts a CROSS JOIN unnest(ARRAY['openvpn','l2tp_ipsec']) p
WHERE a.username IN ('shop_a_account','shop_b_account');
INSERT INTO remote_live_sessions(node_id,protocol,session_id,username,client_ip,connected_at)
VALUES(3,'openvpn','stale','shop_a_second','192.0.2.1',now()),(2,'openvpn','deleted','fixture_deleted','192.0.2.1',now());
INSERT INTO user_assignments(resource_id,node_id,desired)
SELECT a.resource_id,l.node_id,true FROM user_accounts a JOIN user_locations l
ON l.id=CASE WHEN a.username='admin_account' THEN 1 ELSE 2 END WHERE a.active;`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
SELECT gen_random_uuid(), 'fixture_offline_'||n, $1, '{}', '{"wireguard_devices":1,"connection_mode":"strict","expiry_type":"none"}',
true, false, 1, '\x01', decode(repeat('ab', 32), 'hex') FROM generate_series(1,225) n`, first); err != nil {
		t.Fatal(err)
	}
	var localResource string
	if err := e.pool.QueryRow(e.ctx, `SELECT resource_id::text FROM user_accounts WHERE username='admin_account'`).Scan(&localResource); err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionsHandler(service, e.server.URL, usersStatsFixtureSource{{Name: localResource, ClientID: "123", RealHost: "192.0.2.2", Connected: time.Now().Unix()}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err = NewWireGuardUsersHandler(service, e.server.URL, sessions)
	if err != nil {
		t.Fatal(err)
	}

	stats := func(token, query string, status int, want map[string]int64) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/users/stats?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, req)
		if result.Code != status {
			t.Fatalf("stats %q status %d, want %d", query, result.Code, status)
		}
		if want == nil {
			return
		}
		var got map[string]int64
		if err := json.Unmarshal(result.Body.Bytes(), &got); err != nil || len(got) != len(want) {
			t.Fatalf("stats response invalid: %v", err)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("stats %q %s: %d want %d", query, k, got[k], v)
			}
		}
	}
	stats(adminToken, "owner=mine", 200, map[string]int64{"total": 1, "active": 1, "online": 1, "expired": 0})
	stats(adminToken, "owner=all", 200, map[string]int64{"total": 229, "active": 228, "online": 3, "expired": 1})
	stats(firstToken, "", 200, map[string]int64{"total": 227, "active": 226, "online": 1, "expired": 1})
	stats(firstToken, "owner=all", 403, nil)
	stats(adminToken, fmt.Sprintf("owner=%d", second), 200, map[string]int64{"total": 1, "active": 1, "online": 1, "expired": 0})
	stats(firstToken, fmt.Sprintf("owner=%d", second), 403, nil)
	stats(adminToken, "owner=all&username=irrelevant", 422, nil)
	for _, tc := range []struct {
		query    string
		total    int64
		wantName string
	}{
		{"online=true&limit=1", 1, "shop_a_account"},
		{"online=true&limit=1&offset=1", 1, ""},
		{"online=true&username=offline&limit=1", 0, ""},
		{"status=expired&limit=1", 1, "shop_a_second"},
		{"online=true&status=expired&limit=1", 0, ""},
		{"online=true&protocol=openvpn&node_id=2&limit=1", 1, "shop_a_account"},
	} {
		result := call(firstToken, tc.query)
		var data wgUsersPageDTO
		if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &data) != nil || data.Total != tc.total {
			t.Errorf("%s: status=%d filtered total=%d want %d", tc.query, result.Code, data.Total, tc.total)
			continue
		}
		if tc.wantName == "" && len(data.Items) != 0 || tc.wantName != "" && (len(data.Items) != 1 || data.Items[0].Username != tc.wantName) {
			t.Errorf("%s: unexpected filtered page", tc.query)
		}
	}
}
