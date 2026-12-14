package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"apadana.local/apadana/db/migrations"
)

func TestPanelTrafficHistorySurvivesResetAndDeletion(t *testing.T) {
	e := authDatabase(t)
	token, _ := authSetup(t, e)
	var owner int64
	if err := e.pool.QueryRow(e.ctx, "SELECT id FROM identity_admins WHERE role='admin'").Scan(&owner); err != nil {
		t.Fatal(err)
	}
	const resource = "24111111-1111-4111-8111-111111111111"
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(e.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 VALUES($1,'meteruser',$2,'{}','{}'::jsonb,true,false,1,decode('01','hex'),decode(repeat('00',32),'hex'))`, resource, owner)
	mustExec("INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) VALUES($1,30,40)", resource)
	mustExec(`INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
 VALUES($1,(clock_timestamp() AT TIME ZONE 'UTC')::date,20,10)
 ON CONFLICT (user_id,bucket_date) DO UPDATE SET rx_bytes=accounting_traffic_days.rx_bytes+EXCLUDED.rx_bytes, tx_bytes=accounting_traffic_days.tx_bytes+EXCLUDED.tx_bytes`, resource)
	mustExec(`INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
 VALUES($1,(clock_timestamp() AT TIME ZONE 'UTC')::date,20,20)
 ON CONFLICT (user_id,bucket_date) DO UPDATE SET rx_bytes=accounting_traffic_days.rx_bytes+EXCLUDED.rx_bytes, tx_bytes=accounting_traffic_days.tx_bytes+EXCLUDED.tx_bytes`, resource)
	h, err := NewTrafficHandler(e.pool, e.store, e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	type historyView struct {
		Series  []trafficPoint `json:"panel_history_series"`
		Periods struct {
			PanelHistory    trafficPoint `json:"panel_history"`
			CurrentAccounts trafficPoint `json:"current_accounts"`
		} `json:"period_totals"`
	}
	capture := func() historyView {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/traffic/analytics?range=daily", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("traffic request: %d %s", response.Code, response.Body)
		}
		body := response.Body.Bytes()
		var view historyView
		if err := json.Unmarshal(body, &view); err != nil {
			t.Fatal(err)
		}
		return view
	}
	before := capture()
	if len(before.Series) != 7 || before.Series[6].Total != 70 || before.Periods.PanelHistory.Total != 70 || before.Periods.CurrentAccounts.Total != 70 {
		t.Fatalf("incorrect initial traffic: %+v", before)
	}
	mustExec("DELETE FROM accounting_traffic_days WHERE user_id=$1", resource)
	after := capture()
	if !reflect.DeepEqual(before.Series, after.Series) || after.Periods.PanelHistory.Total != 70 || after.Periods.CurrentAccounts.Total != 0 {
		t.Fatalf("reset lost or duplicated panel history: %+v", after)
	}
	mustExec(`INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
 VALUES($1,(clock_timestamp() AT TIME ZONE 'UTC')::date,8,2)`, resource)
	beforeDeletion := capture()
	if beforeDeletion.Periods.PanelHistory.Total != 80 || beforeDeletion.Periods.CurrentAccounts.Total != 10 {
		t.Fatalf("new traffic after reset was lost or double-counted: %+v", beforeDeletion)
	}
	mustExec("UPDATE user_accounts SET active=false,deleted=true,erase_pending=true WHERE resource_id=$1", resource)
	after = capture()
	if !reflect.DeepEqual(beforeDeletion.Series, after.Series) || after.Periods.PanelHistory.Total != 80 || after.Periods.CurrentAccounts.Total != 0 {
		t.Fatalf("deletion lost or duplicated panel history: %+v", after)
	}
	var erased bool
	if err := e.pool.QueryRow(e.ctx, "SELECT apadana_erase_user(id) FROM user_accounts WHERE resource_id=$1", resource).Scan(&erased); err != nil || !erased {
		t.Fatalf("final account erasure: %v, %v", erased, err)
	}
	after = capture()
	if !reflect.DeepEqual(beforeDeletion.Series, after.Series) || after.Periods.PanelHistory.Total != 80 || after.Periods.CurrentAccounts.Total != 0 {
		t.Fatalf("final erasure lost or duplicated panel history: %+v", after)
	}
	var linked bool
	if err := e.pool.QueryRow(e.ctx, "SELECT EXISTS(SELECT 1 FROM accounting_history_days WHERE user_id=$1)", resource).Scan(&linked); err != nil || linked {
		t.Fatalf("panel history retained an erased account reference: %v, %v", linked, err)
	}
	mustExec("UPDATE identity_admins SET role='reseller' WHERE id=$1", owner)
	request := httptest.NewRequest(http.MethodGet, e.server.URL+"/api/v1/traffic/analytics?range=daily", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("reseller traffic request: %d %s", response.Code, response.Body)
	}
	var view map[string]json.RawMessage
	if err = json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if _, found := view["panel_history_series"]; found {
		t.Fatal("reseller response exposed admin history")
	}
	if _, found := view["period_totals"]; found {
		t.Fatal("reseller response exposed admin period totals")
	}
}

func TestPanelTrafficHistoryMigrationBackfillsOnlyAggregateDates(t *testing.T) {
	e := authDatabase(t)
	authSetup(t, e)
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(e.ctx)
	if _, err := tx.Exec(e.ctx, `DROP FUNCTION accounting_history_capture() CASCADE;
 DROP FUNCTION accounting_history_erase_user() CASCADE;
 DROP TABLE accounting_history_days,accounting_history_erased_days;
 INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 SELECT '24111111-1111-4111-8111-111111111111','historyuser',id,'{}','{}'::jsonb,true,false,1,decode('01','hex'),decode(repeat('00',32),'hex')
 FROM identity_admins WHERE role='admin';
 INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
 VALUES('24111111-1111-4111-8111-111111111111','2025-01-01',21,10),
       ('24111111-1111-4111-8111-111111111112','2025-01-01',14,7),
       ('24111111-1111-4111-8111-111111111112','2025-01-02',5,4)`); err != nil {
		t.Fatal(err)
	}
	migration, err := migrations.Files.ReadFile("0070_traffic_period_history.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(e.ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(e.ctx, `SELECT rx_bytes,tx_bytes FROM (
 SELECT bucket_date,rx_bytes,tx_bytes,0 AS erased FROM accounting_history_days
 UNION ALL
 SELECT bucket_date,rx_bytes,tx_bytes,1 AS erased FROM accounting_history_erased_days
 ) history ORDER BY bucket_date,erased`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out [][2]int64
	for rows.Next() {
		var pair [2]int64
		if err = rows.Scan(&pair[0], &pair[1]); err != nil {
			t.Fatal(err)
		}
		out = append(out, pair)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, [][2]int64{{21, 10}, {14, 7}, {5, 4}}) {
		t.Fatalf("incorrect historical backfill: %v", out)
	}
	var orphaned bool
	if err := tx.QueryRow(e.ctx, "SELECT EXISTS(SELECT 1 FROM accounting_traffic_days WHERE user_id='24111111-1111-4111-8111-111111111112')").Scan(&orphaned); err != nil || orphaned {
		t.Fatalf("orphaned account history was not anonymized: %v, %v", orphaned, err)
	}
}
