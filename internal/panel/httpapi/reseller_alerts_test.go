package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestResellerAlertsUsesOnlyAuthenticatedOwnerAndAccountedQuota(t *testing.T) {
	e := authDatabase(t)
	admin, _ := authSetup(t, e)
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(e.ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	makeReseller := func(name string, seed byte) (int64, string) {
		t.Helper()
		var id int64
		if err := e.pool.QueryRow(e.ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
 SELECT $1,password_hash,'reseller',1,true,false FROM identity_admins WHERE role='admin' RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		credential, err := e.store.Credential(e.ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		raw := [32]byte{seed}
		if _, err = e.store.Login(e.ctx, credential, hashSession(raw), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return id, base64.RawURLEncoding.EncodeToString(raw[:])
	}
	first, firstToken := makeReseller("ResellerFirst", 1)
	second, secondToken := makeReseller("ResellerSecond", 2)
	seed := func(name, resource string, owner int64, policy string, deleted bool) {
		t.Helper()
		exec(`INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 VALUES($1,$2,$3,'{}',$4::jsonb,NOT $5,$5,1,'\x01',decode(repeat('00',32),'hex'))`, resource, name, owner, policy, deleted)
	}
	details := func(days int) string {
		b, err := json.Marshal(map[string]any{"expiry_type": "fixed", "expiry_at": time.Now().UTC().AddDate(0, 0, days).Format(time.RFC3339), "volume_bytes": 100})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const low = "a1411111-1111-4111-8111-111111111111"
	seed("OwnedQuota", low, first, `{"expiry_type":"none","volume_bytes":100}`, false)
	seed("OwnedExpiring", "a2411111-1111-4111-8111-111111111111", first, details(2), false)
	seed("OwnedExpired", "a3411111-1111-4111-8111-111111111111", first, details(-1), false)
	seed("OwnedDeleted", "a4411111-1111-4111-8111-111111111111", first, details(1), true)
	seed("OtherExpiring", "a5411111-1111-4111-8111-111111111111", second, details(1), false)
	seed("Unbounded", "a6411111-1111-4111-8111-111111111111", first, `{"expiry_type":"none"}`, false)
	exec(`INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) VALUES($1,0,110)`, low)
	exec(`INSERT INTO accounting_billing_periods(period_id,user_id,cutoff_upload_bytes,cutoff_download_bytes)
 VALUES('b1411111-1111-4111-8111-111111111111',$1,0,50)`, low)
	exec(`INSERT INTO user_locations(id,node_id,name,is_main) VALUES(2,gen_random_uuid(),'fixture',false);
 INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols) VALUES(2,'edge.example.test',22,'test','active','{openvpn}')`)
	exec(`INSERT INTO remote_usage(node_id,username,upload_bytes,download_bytes,owner_id) VALUES(2,'OwnedQuota',0,40,$1)`, low)
	exec(`INSERT INTO remote_usage_baselines(user_id,node_id,upload_bytes,download_bytes) VALUES($1,2,0,20)`, low)
	h, err := NewTrafficHandler(e.pool, e.store, "http://panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	SetTrafficProtocolUsage(h, fixedProtocolUsage{low: {"openvpn": {0, 10}}})
	call := func(token, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://panel.example.test/api/v1/traffic/reseller-alerts"+query, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("guest status: %d", w.Code)
	}
	if w := call(admin, ""); w.Code != http.StatusForbidden {
		t.Fatalf("admin status: %d", w.Code)
	}
	previous := keyGate
	t.Cleanup(func() { UseAPIKeys(previous) })
	const key = "apadana_fixture"
	UseAPIKeys(&fakeKeys{known: key})
	if w := call(key, ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "insufficient scope") {
		t.Fatal("an API key without stats.read could access alerts")
	}
	if w := call(firstToken, "?owner_id="+strconv.FormatInt(second, 10)); w.Code != http.StatusBadRequest {
		t.Fatalf("ownership override status: %d", w.Code)
	}
	w := call(firstToken, "")
	if w.Code != http.StatusOK {
		t.Fatalf("reseller status: %d", w.Code)
	}
	var data struct {
		Users []struct {
			ID       int64
			Username string
			Reasons  []string
			Expires  *time.Time `json:"expires_at"`
		}
	}
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil || len(data.Users) != 2 {
		t.Fatalf("unexpected owned fixture result: %v", err)
	}
	if data.Users[0].Username != "OwnedExpiring" || data.Users[0].Expires == nil || len(data.Users[0].Reasons) != 1 || data.Users[0].Reasons[0] != "expiring" ||
		data.Users[1].Username != "OwnedQuota" || len(data.Users[1].Reasons) != 1 || data.Users[1].Reasons[0] != "low_traffic" ||
		!strings.Contains(w.Body.String(), `"remaining_bytes":10`) {
		t.Fatal("wrong expiry or reset/remote/pending quota result")
	}
	for _, name := range []string{"OtherExpiring", "OwnedDeleted", "OwnedExpired", "Unbounded", "resource_id", "owner_id"} {
		if strings.Contains(w.Body.String(), name) {
			t.Fatal("unexpected data in owned response")
		}
	}
	w = call(secondToken, "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Owned") || !strings.Contains(w.Body.String(), "OtherExpiring") {
		t.Fatal("second reseller received another owner's alerts")
	}
	var adminID int64
	if err := e.pool.QueryRow(e.ctx, `SELECT id FROM identity_admins WHERE role='admin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	seed("AdminExpiring", "a7411111-1111-4111-8111-111111111111", adminID, details(1), false)
	if adminReport, err := h.(*trafficHandler).resellerAlerts(e.ctx, adminID); err != nil || len(adminReport.Users) != 0 {
		t.Fatal("SQL reseller constraint failed", err)
	}
	firstUse := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	exec(`UPDATE user_accounts SET policy=$2::jsonb WHERE resource_id=$1`, low,
		`{"expiry_type":"first_connection","expiry_days":3,"node_first_unix":`+firstUse+`,"volume_bytes":100}`)
	w = call(firstToken, "")
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil || len(data.Users) != 2 || data.Users[1].Expires == nil ||
		strings.Join(data.Users[1].Reasons, ",") != "expiring,low_traffic" {
		t.Fatal("first-use deadline and low traffic were not reported together", err)
	}
	exec(`INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 SELECT gen_random_uuid(),'ExtraAlert'||n,$1,'{}',$2::jsonb,true,false,1,'\x01',decode(repeat('00',32),'hex')
 FROM generate_series(1,22) n`, second, details(2))
	w = call(secondToken, "")
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil || len(data.Users) != 20 {
		t.Fatal("response was not bounded to 20 alerts", err)
	}

}
