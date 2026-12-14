package wgservice

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
)

func TestInitialRetryPGOneLeasePerAction(t *testing.T) { initialRetryPG(t, false) }

func TestInitialRetryPGDeleteAfterAuthorizationIsDeferredNotCancelled(t *testing.T) {
	initialRetryPG(t, true)
}

func initialRetryPG(t *testing.T, deleteAfterAuthorization bool) {
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	original := f.peer(t, a, wgServicePGNodeOne)
	q := postgres.NewQueue(f.pool)
	retry := func(op string) (MutationResult, error) {
		return f.service.RetryCreate(f.ctx, f.token, op, a.ID, a.Revision, 1, 1, 1)
	}
	claim := func() postgres.Delivery {
		t.Helper()
		ds, e := q.Claim(f.ctx, wgServicePGNodeOne, 1, time.Minute)
		if e != nil || len(ds) != 1 {
			t.Fatalf("claim: count=%d err=%v", len(ds), e)
		}
		return ds[0]
	}
	projected := func(want string) {
		t.Helper()
		ps, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
		if e != nil || len(ps[a.ID].Sync) != 1 || ps[a.ID].Sync[0].State != want || (ps[a.ID].Sync[0].AcknowledgedAt != nil) != (want == "configured") {
			t.Fatalf("expected sync %s; err=%v", want, e)
		}
	}
	op := mutationOperation(7001)
	if _, err := retry(op); !errors.Is(err, ErrConflict) {
		t.Fatal("fresh command accepted as a retry")
	}
	var last postgres.Delivery
	for i := 1; i <= 10; i++ {
		last = claim()
		if last.RecoveryProofRequired || last.Attempts != i || last.ID != original.Command.ID {
			t.Fatal("unexpected ordinary claim")
		}
		if err := q.Fail(f.ctx, last.NodeID, last.ID, last.LeaseToken, "wg_dispatch_transport", time.Second); err != nil {
			t.Fatal(err)
		}

		if _, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET available_at=clock_timestamp() WHERE id=$1`, last.ID); err != nil {
			t.Fatal(err)
		}
	}
	projected("create_failed")
	for _, args := range [][4]int64{{a.Revision + 1, 1, 1, 1}, {a.Revision, 2, 1, 1}, {a.Revision, 1, 2, 1}, {a.Revision, 1, 1, 2}} {
		if _, err := f.service.RetryCreate(f.ctx, f.token, op, a.ID, args[0], args[1], args[2], args[3]); !errors.Is(err, ErrConflict) {
			t.Fatal("stale selector accepted")
		}
	}
	if result, err := retry(op); err != nil || result.Replay || result.Account.Revision != a.Revision {
		t.Fatalf("authorization: %v", err)
	}
	projected("pending")

	if deleteAfterAuthorization {
		r, err := f.service.Delete(f.ctx, f.token, mutationOperation(7004), a.ID, a.Revision)
		if err != nil || !r.Account.Deleted {
			t.Fatal("delete while the create is still in flight was refused", err)
		}
		if p, e := f.wg.Get(f.ctx, original.NodeID, original.ResourceID); e != nil || p.State != "pending" {
			t.Fatal("authorized retry became never-dispatched", e, p.State)
		}
		var deferred bool
		if err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_converge WHERE user_id=$1)`, a.ID).Scan(&deferred); err != nil || !deferred {
			t.Fatal("delete was not deferred", err)
		}
		return
	}
	if err := q.Acknowledge(f.ctx, last.NodeID, last.ID, last.LeaseToken, last.Digest); !errors.Is(err, postgres.ErrLeaseLost) {
		t.Fatal("stale delivery token acknowledged retry", err)
	}

	if result, err := retry(op); err != nil || !result.Replay {
		t.Fatal("authorization replay failed", err)
	}
	if _, err := retry(mutationOperation(7002)); !errors.Is(err, ErrConflict) {
		t.Fatal("overlapping authorization accepted")
	}
	var witness bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM user_wireguard_actions WHERE operation_id=$1 AND parent_ids[1]=$2 AND parent_digests[1]=$3 AND retry_after_attempts=10 AND retry_previous_error='wg_dispatch_transport' AND retry_previous_finish IS NOT NULL)`, op, last.ID, last.Digest).Scan(&witness); err != nil || !witness {
		t.Fatal("missing prior failure witness")
	}
	d := claim()
	if d.Attempts != 11 || !d.RecoveryProofRequired || d.ID != last.ID || !bytes.Equal(d.Payload, last.Payload) || !bytes.Equal(d.Digest, last.Digest) {
		t.Fatal("recovery altered immutable command or attempt budget")
	}
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.wg.DispatchMaterialTx(f.ctx, tx, d); return e }); err != nil {
		t.Fatal("exact recovery could not dispatch", err)
	}
	forged := d
	forged.RecoveryProofRequired = false
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.wg.DispatchMaterialTx(f.ctx, tx, forged); return e }); err == nil {
		t.Fatal("recovery marker downgrade accepted")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1`, d.ID); err != nil {
		t.Fatal(err)
	}
	if ds, err := q.Claim(f.ctx, d.NodeID, 1, time.Minute); err != nil || len(ds) != 0 {
		t.Fatal("crash redelivered spent grant")
	}
	projected("create_failed")
	if result, err := retry(op); err != nil || !result.Replay {
		t.Fatal("spent request was not idempotent")
	}
	if ds, err := q.Claim(f.ctx, d.NodeID, 1, time.Minute); err != nil || len(ds) != 0 {
		t.Fatal("replay issued another lease")
	}
	if _, err := retry(mutationOperation(7002)); err != nil {
		t.Fatal("new explicit authorization failed", err)
	}
	f.complete(t, d.NodeID)
	projected("configured")
	if _, err := retry(mutationOperation(7003)); !errors.Is(err, ErrConflict) {
		t.Fatal("active command retried")
	}
	if result, err := retry(op); err != nil || !result.Replay {
		t.Fatal("historical authorization lost after ACK", err)
	}
	f.counts(t, map[string]int{"sync_commands": 1, "protocol_secrets": 2, "accounting_lifetimes": 1, "user_wireguard_actions": 2})
}
