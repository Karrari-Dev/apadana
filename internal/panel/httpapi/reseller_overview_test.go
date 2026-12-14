package httpapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func TestResellerOverviewSummaryUsesOnlyAuthenticatedOwner(t *testing.T) {
	e := authDatabase(t)
	adminToken, _ := authSetup(t, e)
	var adminID int64
	if err := e.pool.QueryRow(e.ctx, "SELECT id FROM identity_admins WHERE role='admin'").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	h, err := NewTrafficHandler(e.pool, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(owner int64, username string, active bool, down, up int64) {
		t.Helper()
		var resource string
		if err := e.pool.QueryRow(e.ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
VALUES (gen_random_uuid(),$1,$2,'{}','{}'::jsonb,$3,false,1,decode('01','hex'),decode(repeat('00',32),'hex')) RETURNING resource_id`, username, owner, active).Scan(&resource); err != nil {
			t.Fatal(err)
		}
		if _, err := e.pool.Exec(e.ctx, `INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
VALUES ($1,(clock_timestamp() AT TIME ZONE 'UTC')::date,$2,$3)`, resource, down, up); err != nil {
			t.Fatal(err)
		}
	}
	makeReseller := func(username string) (int64, string) {
		t.Helper()
		var owner int64
		if err := e.pool.QueryRow(e.ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
SELECT $1,password_hash,'reseller',1,true,false FROM identity_admins WHERE id=$2 RETURNING id`, username, adminID).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		credential, err := e.store.Credential(e.ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.Login(e.ctx, credential, hashSession(raw), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return owner, base64.RawURLEncoding.EncodeToString(raw[:])
	}
	first, firstToken := makeReseller("first-shop")
	second, secondToken := makeReseller("second-shop")
	seed(adminID, "admin-owner-user", true, 600, 400)
	seed(first, "first-shop-user", true, 52, 18)
	seed(first, "first-shop-suspended", false, 5, 2)
	seed(second, "second-shop-user", true, 19, 84)
	for _, test := range []struct {
		name, token             string
		users, active, down, up int64
	}{
		{"admin", adminToken, 1, 1, 600, 400},
		{"first reseller", firstToken, 2, 1, 57, 20},
		{"second reseller", secondToken, 1, 1, 19, 84},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/traffic/summary", nil)
			request.Header.Set("Authorization", "Bearer "+test.token)
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			var summary trafficSummary
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &summary) != nil {
				t.Fatalf("unexpected summary status %d", response.Code)
			}
			if summary.TotalUsers != test.users || summary.ActiveUsers != test.active ||
				summary.TrafficTodayDown != test.down || summary.TrafficTodayUp != test.up ||
				summary.TrafficToday != test.down+test.up {
				t.Fatalf("unscoped or inconsistent summary: %+v", summary)
			}
			seriesReq := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/traffic/reseller-series", nil)
			seriesReq.Header.Set("Authorization", "Bearer "+test.token)
			seriesResp := httptest.NewRecorder()
			h.ServeHTTP(seriesResp, seriesReq)
			if test.name == "admin" {
				if seriesResp.Code != http.StatusForbidden {
					t.Fatalf("admin should use its existing endpoint, got %d", seriesResp.Code)
				}
				return
			}
			var fields map[string]json.RawMessage
			if seriesResp.Code != http.StatusOK || json.Unmarshal(seriesResp.Body.Bytes(), &fields) != nil || len(fields) != 1 {
				t.Fatalf("unexpected reseller series status or response shape: %d", seriesResp.Code)
			}
			var points []trafficPoint
			if json.Unmarshal(fields["series"], &points) != nil || len(points) != 7 {
				t.Fatal("reseller series is not seven UTC daily buckets")
			}
			last := points[len(points)-1]
			if last.Down != test.down || last.Up != test.up || last.Total != test.down+test.up {
				t.Fatalf("reseller series was not scoped: %+v", last)
			}

		})
	}
}

func TestResellerOverviewProtocolTrafficIsScopedAndUsesAccountedDeltas(t *testing.T) {
	e := authDatabase(t)
	adminToken, _ := authSetup(t, e)
	var adminID int64
	if err := e.pool.QueryRow(e.ctx, `SELECT id FROM identity_admins WHERE role='admin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	makeShop := func(name string) (int64, string) {
		t.Helper()
		var owner int64
		if err := e.pool.QueryRow(e.ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
SELECT $1,password_hash,'reseller',1,true,false FROM identity_admins WHERE id=$2 RETURNING id`, name, adminID).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		credential, err := e.store.Credential(e.ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.Login(e.ctx, credential, hashSession(raw), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return owner, base64.RawURLEncoding.EncodeToString(raw[:])
	}
	owner, token := makeShop("meter-shop")
	other, otherToken := makeShop("different-shop")
	_, emptyToken := makeShop("empty-shop")
	const mine = "24111111-1111-4111-8111-111111111111"
	const theirs = "24111111-1111-4111-8111-111111111112"
	const deleted = "24111111-1111-4111-8111-111111111113"
	const admin = "24111111-1111-4111-8111-111111111114"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(e.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
VALUES($1,'mine',$5,'{}','{}',false,false,1,'\x01',decode(repeat('00',32),'hex')),
($2,'theirs',$6,'{}','{}',true,false,1,'\x01',decode(repeat('00',32),'hex')),
($3,'deleted',$5,'{}','{}',false,true,1,'\x01',decode(repeat('00',32),'hex')),
($4,'admin',$7,'{}','{}',true,false,1,'\x01',decode(repeat('00',32),'hex'))`, mine, theirs, deleted, admin, owner, other, adminID)
	exec(`INSERT INTO user_locations(id,node_id,name,is_main) VALUES(2,gen_random_uuid(),'fixture',false);
INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols) VALUES(2,'edge.example.test',22,'test','active','{openvpn,anyconnect}')`)
	exec(`INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes)
VALUES($1,44,66),($2,20,10),($3,900,800),($4,600,700)`, mine, theirs, deleted, admin)
	exec(`INSERT INTO accounting_protocol_totals(user_id,protocol,upload_bytes,download_bytes)
VALUES($1,'wireguard',40,60),($1,'l2tp',4,6),($2,'openvpn',20,10),($3,'l2tp',900,800),($4,'openvpn',600,700)`, mine, theirs, deleted, admin)
	exec(`INSERT INTO accounting_billing_periods(period_id,user_id,cutoff_upload_bytes,cutoff_download_bytes,late_upload_bytes,late_download_bytes)
VALUES('25222222-2222-4222-8222-222222222222',$1,10,20,1,2)`, mine)
	exec(`INSERT INTO accounting_protocol_periods(period_id,protocol,cutoff_upload_bytes,cutoff_download_bytes,late_upload_bytes,late_download_bytes)
SELECT period_id,'wireguard',10,20,1,2 FROM accounting_billing_periods WHERE user_id=$1`, mine)
	exec(`INSERT INTO remote_usage_protocols(node_id,user_id,epoch,protocol,upload_bytes,download_bytes,base_upload_bytes,base_download_bytes)
VALUES(2,$1,'10000000000000000000000000000000','openvpn',20,40,4,8),
(2,$1,'10000000000000000000000000000000','ocserv',10,20,1,2),
(2,$2,'10000000000000000000000000000000','openvpn',400,300,0,0)`, mine, theirs)
	h, err := NewTrafficHandler(e.pool, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	SetTrafficProtocolUsage(h, fixedProtocolUsage{mine: {"openvpn": {5, 7}}, theirs: {"l2tp": {31, 37}}, deleted: {"l2tp": {300, 400}}, admin: {"openvpn": {500, 500}}})
	get := func(token, query string, status int, want []trafficProtocol) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/traffic/reseller-protocols"+query, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("unexpected status %d, want %d", w.Code, status)
		}
		if want == nil {
			return
		}
		var fields map[string]json.RawMessage
		var rows []trafficProtocol
		if json.Unmarshal(w.Body.Bytes(), &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["by_protocol"], &rows) != nil || !reflect.DeepEqual(rows, want) {
			t.Fatalf("unexpected protocol aggregates: %+v", rows)
		}
		var raw []map[string]json.RawMessage
		if json.Unmarshal(fields["by_protocol"], &raw) != nil {
			t.Fatal("invalid protocol objects")
		}
		for _, row := range raw {
			if len(row) != 4 || row["protocol"] == nil || row["rx_bytes"] == nil || row["tx_bytes"] == nil || row["total_bytes"] == nil {
				t.Fatal("unexpected response fields")
			}
		}
	}
	get(token, "", 200, []trafficProtocol{{"openvpn", 39, 21, 60}, {"wireguard", 38, 29, 67}, {"anyconnect", 18, 9, 27}, {"l2tp_ipsec", 6, 4, 10}})
	get(otherToken, "", 200, []trafficProtocol{{"openvpn", 310, 420, 730}, {Protocol: "wireguard"}, {Protocol: "anyconnect"}, {"l2tp_ipsec", 37, 31, 68}})
	get(emptyToken, "", 200, []trafficProtocol{{Protocol: "openvpn"}, {Protocol: "wireguard"}, {Protocol: "anyconnect"}, {Protocol: "l2tp_ipsec"}})
	get(adminToken, "", 403, nil)
	get("", "", 401, nil)
	get(token, "?owner=all", 400, nil)
	get(token, "?owner_id=2", 400, nil)
	previous := keyGate
	t.Cleanup(func() { UseAPIKeys(previous) })
	const key = "apadana_fixture"
	UseAPIKeys(&fakeKeys{known: key})
	get(key, "", 403, nil)

}
