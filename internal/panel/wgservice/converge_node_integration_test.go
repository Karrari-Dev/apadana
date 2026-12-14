package wgservice

import (
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

func TestConvergePGNodeRemovedWhileQueued(t *testing.T) {
	f := managedPG(t)
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	delete(f.service.interfaces, wgServicePGNodeTwo)
	in := managedFiniteInput()
	in.NodeIDs = []int64{1, 2}
	a := f.create(t, in).Account
	f.complete(t, wgServicePGNodeOne)
	off := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	on := ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}
	a = mutationChange(t, f, a, mutationOperation(95), off).Account
	f.complete(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(96), on).Account
	main := f.peer(t, a, wgServicePGNodeOne)
	if main.State != "pending" {
		t.Fatal("main resume did not stay in flight", main.State)
	}
	r, err := f.service.Change(f.ctx, f.token, mutationOperation(97), a.ID, a.Revision, ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{2}}})
	if err != nil {
		t.Fatal("dropping the away panel node from the user was refused", err)
	}
	if row := readConverge(t, f, a.ID); !row.exists {
		t.Fatal("the change was not deferred")
	}
	err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, e := tx.Exec(f.ctx, `WITH gone AS (DELETE FROM user_assignments WHERE node_id=$1 RETURNING resource_id)
UPDATE user_accounts u SET active=false, revision=revision+1, updated_at=clock_timestamp() WHERE u.resource_id IN (SELECT resource_id FROM gone) AND NOT u.deleted AND u.active
AND NOT EXISTS (SELECT 1 FROM user_assignments g WHERE g.resource_id=u.resource_id AND g.desired AND g.node_id<>$1)`, wgServicePGNodeTwo); e != nil {
			return e
		}
		_, e := tx.Exec(f.ctx, `UPDATE wireguard_user_policy_intents p SET account_revision=u.revision FROM user_accounts u WHERE p.user_id=u.resource_id AND u.id=$1`, a.ID)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	cur, err := f.service.Get(f.ctx, f.token, a.ID)
	if err != nil || cur.Active || len(cur.NodeIDs) != 0 || cur.Revision <= r.Account.Revision {
		t.Fatal("node removal did not close the user like the node service", err, cur.Active, cur.NodeIDs)
	}
	if err := convergeNow(t, f.pool, f.service); err != nil {
		t.Fatal(err)
	}
	if row := readConverge(t, f, a.ID); !row.exists || !strings.Contains(row.reason, "acknowledge") {
		t.Fatalf("expected to wait for the panel node, got %+v", row)
	}
	f.complete(t, wgServicePGNodeOne)
	if err := convergeNow(t, f.pool, f.service); err != nil {
		t.Fatal(err)
	}
	if row := readConverge(t, f, a.ID); row.exists {
		t.Fatalf("queue entry not cleared after the panel node returned: %+v", row)
	}
	f.complete(t, wgServicePGNodeOne)
	var live int
	if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM wireguard_placements p JOIN user_wireguard_bindings b ON b.node_id=p.node_id AND b.peer_resource_id=p.resource_id WHERE b.user_resource_id=$1 AND p.state NOT IN ('retired','cancelled_retired','epoch_retired')`, a.ResourceID).Scan(&live); err != nil || live != 0 {
		t.Fatal("a WireGuard peer was left live after the node was removed", err, live)
	}
}
