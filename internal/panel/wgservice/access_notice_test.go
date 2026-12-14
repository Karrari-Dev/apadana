package wgservice

import (
	"testing"
	"time"
)

func TestClosureNoticeUsesTheRealReason(t *testing.T) {
	limit := int64(100)
	when := time.Date(2020, 1, 2, 3, 4, 0, 0, time.UTC).Unix()
	expired := closureNotice("alice", "shop", accessResult{Used: 10, Expired: true, Expiry: when}, &limit)
	if expired.Kind != "time" || expired.Expiry != time.Date(2020, 1, 2, 3, 4, 0, 0, time.UTC).Unix() || expired.Owner != "shop" {
		t.Fatal(expired)
	}
	data := closureNotice("alice", "", accessResult{Used: 120, Quota: true}, &limit)
	if data.Kind != "data" || data.Limit != limit || data.Used != 120 {
		t.Fatal(data)
	}
	both := closureNotice("alice", "", accessResult{Used: 120, Quota: true, Expired: true, Expiry: when}, &limit)
	if both.Kind != "both" || both.Reason != "date passed and data limit reached" {
		t.Fatal(both)
	}
}

func TestSuspendingIgnoresResume(t *testing.T) {
	if suspending(mutationSnapshot{placements: []placementIntent{{action: "resume"}}}) {
		t.Fatal("resume alerted")
	}
	if !suspending(mutationSnapshot{placements: []placementIntent{{action: "suspend"}}}) {
		t.Fatal("suspend was quiet")
	}
	if !suspending(mutationSnapshot{placements: []placementIntent{{action: "epoch_suspend"}}}) {
		t.Fatal("epoch suspend was quiet")
	}
}

func TestFreshClosuresAlertsOnceUntilTheUserLeaves(t *testing.T) {
	closureSeen.Lock()
	closureSeen.open = map[string]bool{}
	closureSeen.Unlock()
	first := freshClosures([]ClosedNotice{{Username: "plain", Kind: "time"}})
	second := freshClosures([]ClosedNotice{{Username: "plain", Kind: "time"}})
	if len(first) != 1 || len(second) != 0 {
		t.Fatal(first, second)
	}
	freshClosures(nil)
	again := freshClosures([]ClosedNotice{{Username: "plain", Kind: "time"}})
	if len(again) != 1 {
		t.Fatal(again)
	}
}

func TestClosedWithoutWireGuardStillAlerts(t *testing.T) {
	resetPlainClosure(t)
	f := managedPG(t)
	_, err := f.pool.Exec(f.ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
		VALUES (gen_random_uuid(), 'plainexpired', $1, '{}', '{"expiry_type":"fixed","expiry_at":"2020-01-02T03:04:00Z"}', true, false, 1, '\x01', decode(repeat('cd',32),'hex'))`, f.adminID)
	if err != nil {
		t.Fatal(err)
	}
	notices, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, notice := range notices {
		if notice.Username == "plainexpired" && notice.Kind == "time" && notice.Expiry == time.Date(2020, 1, 2, 3, 4, 0, 0, time.UTC).Unix() {
			return
		}
	}
	t.Fatal(notices)
}

func TestPlainClosureAlertSurvivesRestart(t *testing.T) {
	resetPlainClosure(t)
	f := managedPG(t)
	plainClosureMu.Lock()
	plainClosureLimit = 1
	plainClosureMu.Unlock()
	insertPlain := func(name, expiry string) {
		t.Helper()
		_, err := f.pool.Exec(f.ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
			VALUES (gen_random_uuid(), $2, $1, '{}', jsonb_build_object('expiry_type','fixed','expiry_at',$3::text), true, false, 1, '\x01', decode(repeat('cd',32),'hex'))`, f.adminID, name, expiry)
		if err != nil {
			t.Fatal(err)
		}
	}
	insertPlain("pageone", "2020-01-02T03:04:00Z")
	insertPlain("pagetwo", "2020-01-02T03:04:00Z")
	var firstID, secondID int64
	var firstName, secondName string
	if err := f.pool.QueryRow(f.ctx, `SELECT id, username FROM user_accounts WHERE username IN ('pageone','pagetwo') ORDER BY id LIMIT 1`).Scan(&firstID, &firstName); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(f.ctx, `SELECT id, username FROM user_accounts WHERE username IN ('pageone','pagetwo') ORDER BY id DESC LIMIT 1`).Scan(&secondID, &secondName); err != nil {
		t.Fatal(err)
	}
	first, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil || len(first) != 1 || first[0].Username != firstName {
		t.Fatal(err, first, firstName)
	}
	closureSeen.Lock()
	closureSeen.open = map[string]bool{}
	closureSeen.Unlock()
	if _, err = f.pool.Exec(f.ctx, `DELETE FROM user_closure_alerts`); err != nil {
		t.Fatal(err)
	}
	held, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil || len(held) != 0 {
		t.Fatal("queried again inside 10s", err, held)
	}
	plainClosureMu.Lock()
	plainClosureNext = time.Time{}
	plainCursor = 0
	plainClosureMu.Unlock()
	closureSeen.Lock()
	closureSeen.open = map[string]bool{}
	closureSeen.Unlock()
	page, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil || len(page) != 1 || page[0].Username != firstName {
		t.Fatal(err, page, firstName)
	}
	plainClosureMu.Lock()
	plainClosureNext = time.Time{}
	plainCursor = 0
	plainClosureMu.Unlock()
	closureSeen.Lock()
	closureSeen.open = map[string]bool{}
	closureSeen.Unlock()
	again, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil || len(again) != 1 || again[0].Username != secondName {
		t.Fatal(err, again, secondName)
	}
	plainClosureMu.Lock()
	plainClosureNext = time.Time{}
	plainCursor = 0
	plainClosureMu.Unlock()
	closureSeen.Lock()
	closureSeen.open = map[string]bool{}
	closureSeen.Unlock()
	quiet, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil || len(quiet) != 0 {
		t.Fatal("restart re-alerted", err, quiet)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE user_accounts SET policy=jsonb_build_object('expiry_type','fixed','expiry_at','2099-01-02T03:04:00Z') WHERE id=$1`, secondID); err != nil {
		t.Fatal(err)
	}
	plainClosureMu.Lock()
	plainClosureNext = time.Time{}
	plainClosureMu.Unlock()
	if _, err = f.service.closedWithoutWireGuard(f.ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM user_closure_alerts WHERE user_id=$1`, secondID).Scan(&left); err != nil || left != 0 {
		t.Fatal(left, err)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE user_accounts SET policy=jsonb_build_object('expiry_type','fixed','expiry_at','2020-01-02T03:04:00Z') WHERE id=$1`, secondID); err != nil {
		t.Fatal(err)
	}
	plainClosureMu.Lock()
	plainClosureNext = time.Time{}
	plainCursor = 0
	plainClosureMu.Unlock()
	back, err := f.service.closedWithoutWireGuard(f.ctx)
	if err != nil || len(back) != 1 || back[0].Username != secondName {
		t.Fatal(err, back, secondName)
	}
}

func resetPlainClosure(t *testing.T) {
	t.Helper()
	plainClosureMu.Lock()
	plainClosureNext = time.Time{}
	plainCursor = 0
	plainClosureLimit = 200
	plainClosureMu.Unlock()
	t.Cleanup(func() {
		plainClosureMu.Lock()
		plainClosureNext = time.Time{}
		plainCursor = 0
		plainClosureLimit = 200
		plainClosureMu.Unlock()
	})
}
