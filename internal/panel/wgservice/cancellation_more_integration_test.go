package wgservice

import (
	"errors"
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestServicePGCancelledDisableThenDeletePreservesOriginalZeroEpoch(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	initial := f.peer(t, a, wgServicePGNodeOne)
	disableID, deleteID := mutationOperation(501), mutationOperation(502)
	disable := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	disabled := mutationChange(t, f, a, disableID, disable).Account
	assertCancelledZero(t, f, initial, false)
	out, err := f.service.Delete(f.ctx, f.token, deleteID, a.ID, disabled.Revision)
	if err != nil || out.Replay || !out.Account.Deleted {
		t.Fatal("centrally cancelled disabled user could not be deleted")
	}
	assertCancelledZero(t, f, initial, true)
	f.counts(t, map[string]int{"sync_commands": 1, "wireguard_cancellations": 2, "user_wireguard_action_cancellations": 2})
	var linked bool
	err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(
 SELECT 1 FROM user_wireguard_action_cancellations da
 JOIN wireguard_cancellations d ON d.operation_id=da.cancellation_id
 JOIN wireguard_cancellations p ON p.operation_id=d.parent_operation_id
 JOIN user_wireguard_action_cancellations pa ON pa.cancellation_id=p.operation_id
 WHERE da.operation_id=$1 AND pa.operation_id=$2 AND d.retire AND NOT p.retire
 AND d.ensure_id=p.ensure_id AND d.ensure_id=$3 AND d.ensure_digest=p.ensure_digest
 AND d.node_id=p.node_id AND d.resource_id=p.resource_id AND d.user_id=p.user_id
)`, deleteID, disableID, initial.Command.ID).Scan(&linked)
	if err != nil || !linked {
		t.Fatal("delete lost its distinct disable-parent cancellation witness")
	}
	before := mutationFullSnapshot(t, f)
	old, err := f.service.Change(f.ctx, f.token, disableID, a.ID, a.Revision, disable)
	if err != nil || !old.Replay || !old.Account.Deleted || old.Account.Revision != out.Account.Revision {
		t.Fatal("historical disable replay changed a subsequently deleted account")
	}
	if again, err := f.service.Delete(f.ctx, f.token, deleteID, a.ID, disabled.Revision); err != nil || !again.Replay || !again.Account.Deleted {
		t.Fatal("cancelled-disabled deletion did not replay read-only")
	}
	mutationUnchanged(t, f, before)
}

func TestServicePGCancelledAssignmentReaddPreservesHistoricalProof(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.NodeIDs = []int64{1, 2}
	a := f.create(t, input).Account
	initial := f.peer(t, a, wgServicePGNodeOne)
	removeID := mutationOperation(511)
	remove := ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{2}}}
	removed := mutationChange(t, f, a, removeID, remove).Account
	assertCancelledZero(t, f, initial, true)
	readded := mutationChange(t, f, removed, mutationOperation(512), ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{1, 2}}}).Account
	current := f.peer(t, a, wgServicePGNodeOne)
	if current.ResourceID == initial.ResourceID || current.PublicKey == initial.PublicKey || current.Command.ID == initial.Command.ID || current.State != "pending" || current.Generation != 1 {
		t.Fatal("re-add reused a centrally retired peer identity or key")
	}
	mutationBaseline(t, f, readded, current)
	f.complete(t, wgServicePGNodeOne)
	before := mutationFullSnapshot(t, f)
	if old, err := f.service.Change(f.ctx, f.token, removeID, a.ID, a.Revision, remove); err != nil || !old.Replay || old.Account.Revision != readded.Revision || len(old.Account.NodeIDs) != 2 {
		t.Fatal("old cancellation replay removed a newly assigned peer")
	}
	if old, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input); err != nil || !old.Replay || old.Account.Revision != readded.Revision {
		t.Fatal("original create history became invalid after cancellation and re-add")
	}
	mutationUnchanged(t, f, before)
	assertCancelledZero(t, f, initial, true)
	if after := f.peer(t, readded, wgServicePGNodeOne); after.ResourceID != current.ResourceID || after.PublicKey != current.PublicKey || after.State != "active" {
		t.Fatal("historical retry touched the new current peer")
	}
}

func TestServicePGCancellationLinkFailureRollsBackWholeGraph(t *testing.T) {
	for _, kind := range []string{"disable", "delete"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			_, err := f.pool.Exec(f.ctx, `CREATE FUNCTION cancellation_fixture_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='synthetic cancellation-link failure';END $$;CREATE TRIGGER cancellation_fixture_reject BEFORE INSERT ON user_wireguard_action_cancellations FOR EACH ROW EXECUTE FUNCTION cancellation_fixture_reject()`)
			if err != nil {
				t.Fatal("cannot install private cancellation-link failure")
			}
			before := mutationFullSnapshot(t, f)
			if kind == "disable" {
				_, err = f.service.Change(f.ctx, f.token, mutationOperation(521), a.ID, a.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
			} else {
				_, err = f.service.Delete(f.ctx, f.token, mutationOperation(522), a.ID, a.Revision)
			}
			if err == nil {
				t.Fatal("mutation accepted an unpersisted cancellation witness")
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestServicePGCancellationLinkAttributionAndImmutability(t *testing.T) {
	for _, kind := range []string{"wrong-user", "update", "delete"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			operation := mutationOperation(531)
			mutationChange(t, f, a, operation, ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
			var cancellation string
			if err := f.pool.QueryRow(f.ctx, `SELECT cancellation_id::text FROM user_wireguard_action_cancellations WHERE operation_id=$1`, operation).Scan(&cancellation); err != nil {
				t.Fatal("private cancellation link missing")
			}
			query := `DELETE FROM user_wireguard_action_cancellations WHERE operation_id=$1`
			args := []any{operation}
			if kind == "update" {
				query = `UPDATE user_wireguard_action_cancellations SET cancellation_id=cancellation_id WHERE operation_id=$1`
			}
			if kind == "wrong-user" {
				other := wgServicePGInput()
				other.Username = "CancellationOtherUser"
				created, err := f.service.Create(f.ctx, f.token, mutationOperation(532), other)
				if err != nil {
					t.Fatal("cannot create independent synthetic user")
				}
				otherAction := mutationOperation(533)
				mutationChange(t, f, created.Account, otherAction, ChangeInput{Note: users.Field[*string]{Present: true, Value: nil}})

				query = `INSERT INTO user_wireguard_action_cancellations(operation_id,cancellation_id) VALUES($1,$2)`
				args = []any{otherAction, cancellation}
			}
			before := mutationFullSnapshot(t, f)
			_, err := f.pool.Exec(f.ctx, query, args...)
			var pgerr *pgconn.PgError
			if !errors.As(err, &pgerr) || pgerr.Code != "23514" {
				t.Fatal("cancellation history mutation or foreign linkage escaped its semantic guard")
			}
			if kind == "wrong-user" && pgerr.Message != "user cancellation proof binding mismatch" {
				t.Fatal("foreign cancellation was rejected only by a different constraint")
			}
			mutationUnchanged(t, f, before)
		})
	}
}
