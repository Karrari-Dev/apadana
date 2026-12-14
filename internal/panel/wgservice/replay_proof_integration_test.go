package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

type droppedRemoveFixture struct {
	f          *wgServicePGFixture
	owner      int64
	other      int64
	operation  string
	otherOp    string
	parent     string
	digest     []byte
	node       string
	resourceID string
}

func droppedRemoveSetup(t *testing.T, complete bool) droppedRemoveFixture {
	t.Helper()
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.NodeIDs = []int64{1, 2}
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	other := wgServicePGInput()
	other.Username = "WGOtherUser"
	b, err := f.service.Create(f.ctx, f.token, mutationOperation(990), other)
	if err != nil {
		t.Fatal("cannot create the second user", err)
	}
	f.complete(t, wgServicePGNodeOne)
	mutationChange(t, f, b.Account, mutationOperation(991), ChangeInput{Note: users.Field[*string]{Present: true, Value: nil}})
	op := mutationOperation(30)
	mutationChange(t, f, a, op, ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{2}}})
	if complete {
		f.complete(t, wgServicePGNodeOne)
	}
	d := droppedRemoveFixture{f: f, owner: a.ID, other: b.Account.ID, operation: op, otherOp: mutationOperation(991), node: wgServicePGNodeOne}
	if err = f.pool.QueryRow(f.ctx, `SELECT parent_ids[1]::text,parent_digests[1] FROM user_wireguard_actions WHERE operation_id=$1`, op).Scan(&d.parent, &d.digest); err != nil {
		t.Fatal("cannot read the removal action", err)
	}
	if err = f.pool.QueryRow(f.ctx, `SELECT resource_id::text FROM sync_commands WHERE id=$1`, d.parent).Scan(&d.resourceID); err != nil {
		t.Fatal("cannot read the remove command", err)
	}
	return d
}

func (d droppedRemoveFixture) verify(t *testing.T, user int64, operation string, prepare func(tx pgx.Tx)) error {
	t.Helper()
	tx, err := d.f.pool.Begin(d.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(d.f.ctx)
	prepare(tx)
	return verifyActionProof(d.f.ctx, tx, actionControl{OperationID: operation, Kind: "change", UserID: user}, actionProofs{parents: []string{d.parent}, parentDigests: [][]byte{d.digest}})
}

func (d droppedRemoveFixture) exec(t *testing.T, tx pgx.Tx, query string, args ...any) {
	t.Helper()
	if _, err := tx.Exec(d.f.ctx, `SELECT set_config('session_replication_role','replica',true)`); err != nil {
		t.Fatal("cannot disable triggers for the fixture", err)
	}
	if _, err := tx.Exec(d.f.ctx, query, args...); err != nil {
		t.Fatal("fixture edit failed", err)
	}
}

func (d droppedRemoveFixture) dropPlacement(t *testing.T, tx pgx.Tx) {
	d.exec(t, tx, `DELETE FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2`, d.node, d.resourceID)
}

func (d droppedRemoveFixture) dropBinding(t *testing.T, tx pgx.Tx) {
	d.exec(t, tx, `DELETE FROM user_wireguard_bindings WHERE node_id=$1 AND peer_resource_id=$2`, d.node, d.resourceID)
}

func TestReplayProofOfADroppedPeersRemoveStaysStrict(t *testing.T) {
	applied := droppedRemoveSetup(t, true)
	none := func(pgx.Tx) {}
	both := func(tx pgx.Tx) { applied.dropPlacement(t, tx); applied.dropBinding(t, tx) }
	t.Run("live-peer-is-accepted-for-its-owner", func(t *testing.T) {
		if err := applied.verify(t, applied.owner, applied.operation, none); err != nil {
			t.Fatal("the owner's own proof was rejected", err)
		}
	})
	t.Run("dropped-peer-is-accepted-for-the-action-owner", func(t *testing.T) {
		if err := applied.verify(t, applied.owner, applied.operation, both); err != nil {
			t.Fatal("a dropped peer's applied remove was rejected", err)
		}
	})
	t.Run("placement-still-present", func(t *testing.T) {
		if err := applied.verify(t, applied.owner, applied.operation, func(tx pgx.Tx) { applied.dropBinding(t, tx) }); err == nil {
			t.Fatal("a remove whose peer still has a placement was accepted")
		}
	})
	t.Run("binding-still-present", func(t *testing.T) {
		if err := applied.verify(t, applied.other, applied.operation, func(tx pgx.Tx) { applied.dropPlacement(t, tx) }); err == nil {
			t.Fatal("a remove whose peer still has a binding was accepted for another user")
		}
	})
	t.Run("another-users-live-peer", func(t *testing.T) {
		if err := applied.verify(t, applied.other, applied.otherOp, none); err == nil {
			t.Fatal("another user's remove command was accepted")
		}
	})
	t.Run("another-users-action-on-a-dropped-peer", func(t *testing.T) {
		if err := applied.verify(t, applied.other, applied.otherOp, both); err == nil {
			t.Fatal("a dropped peer's remove was accepted for another user")
		}
	})
	t.Run("another-users-operation-id-with-the-owner", func(t *testing.T) {
		if err := applied.verify(t, applied.other, applied.operation, both); err == nil {
			t.Fatal("the owner's action was accepted for another user")
		}
	})
	t.Run("a-forged-action-row-of-another-user", func(t *testing.T) {
		err := applied.verify(t, applied.other, applied.otherOp, func(tx pgx.Tx) {
			both(tx)
			applied.exec(t, tx, `UPDATE user_wireguard_actions SET parent_ids=ARRAY[$2::uuid],parent_digests=ARRAY[$3::bytea] WHERE operation_id=$1`, applied.otherOp, applied.parent, applied.digest)
		})
		if err == nil {
			t.Fatal("an action row of another user claimed the dropped peer's remove")
		}
	})
	unapplied := droppedRemoveSetup(t, false)
	t.Run("unapplied-remove", func(t *testing.T) {
		err := unapplied.verify(t, unapplied.owner, unapplied.operation, func(tx pgx.Tx) { unapplied.dropPlacement(t, tx); unapplied.dropBinding(t, tx) })
		if err == nil {
			t.Fatal("an unapplied remove was accepted once its rows were gone")
		}
	})
}
