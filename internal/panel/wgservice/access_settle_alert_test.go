package wgservice

import (
	"encoding/json"
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

func TestNodeSuspensionAlertsOnceAndForgetsAfterRenewal(t *testing.T) {
	resetPlainClosure(t)
	f := managedPG(t)
	var id int64
	var resource string
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
		VALUES (gen_random_uuid(), 'nodeexpired', $1, '{}', '{"expiry_type":"fixed","expiry_at":"2020-01-02T03:04:00Z"}', true, false, 1, '\x01', decode(repeat('cd',32),'hex')) RETURNING id, resource_id::text`, f.adminID).Scan(&id, &resource); err != nil {
		t.Fatal(err)
	}
	settle := func() (bool, []ClosedNotice) {
		t.Helper()
		var alerts []ClosedNotice
		var next bool
		err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			var active, hold bool
			var raw []byte
			if err := tx.QueryRow(f.ctx, `SELECT active, reseller_hold, policy FROM user_accounts WHERE id=$1`, id).Scan(&active, &hold, &raw); err != nil {
				return err
			}
			var policy users.Policy
			if err := json.Unmarshal(raw, &policy); err != nil {
				return err
			}
			var err error
			next, _, err = f.service.settleAccount(f.ctx, tx, id, "nodeexpired", resource, active, hold, policy, &alerts)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return next, alerts
	}
	alertRow := func() bool {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM user_closure_alerts WHERE user_id=$1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	active, alerts := settle()
	if active || len(alerts) != 1 || alerts[0].Username != "nodeexpired" || alerts[0].Kind != "time" {
		t.Fatal("node suspension did not alert", active, alerts)
	}
	if _, err := f.service.closedWithoutWireGuardNow(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !alertRow() {
		t.Fatal("the alert record of a suspended user was dropped")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	plain, err := f.service.closedWithoutWireGuardNow(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, notice := range plain {
		if notice.Username == "nodeexpired" {
			t.Fatal("the plain sweep alerted again", plain)
		}
	}
	if active, alerts = settle(); active || len(alerts) != 0 {
		t.Fatal("the second suspension alerted again", active, alerts)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=true, policy=jsonb_build_object('expiry_type','fixed','expiry_at','2099-01-02T03:04:00Z') WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.closedWithoutWireGuardNow(f.ctx); err != nil {
		t.Fatal(err)
	}
	if alertRow() {
		t.Fatal("the alert record survived the renewal")
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE user_accounts SET policy=jsonb_build_object('expiry_type','fixed','expiry_at','2020-01-02T03:04:00Z') WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if active, alerts = settle(); active || len(alerts) != 1 {
		t.Fatal("a new closure after renewal did not alert", active, alerts)
	}
}
