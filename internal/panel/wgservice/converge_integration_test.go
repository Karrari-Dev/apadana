package wgservice

import (
	"errors"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5/pgxpool"
)

func convergeNow(t *testing.T, pool *pgxpool.Pool, s *Service) error {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `UPDATE wireguard_user_converge SET next_at=clock_timestamp()`); err != nil {
		return err
	}
	return s.ConvergeDeferred(t.Context())
}

type convergeRow struct {
	exists   bool
	attempts int
	reason   string
	wait     time.Duration
}

func readConverge(t *testing.T, f *wgServicePGFixture, id int64) convergeRow {
	t.Helper()
	var r convergeRow
	var seconds float64
	err := f.pool.QueryRow(f.ctx, `SELECT attempts, COALESCE(last_error,''), EXTRACT(EPOCH FROM next_at-clock_timestamp()) FROM wireguard_user_converge WHERE user_id=$1`, id).Scan(&r.attempts, &r.reason, &seconds)
	if err == nil {
		r.exists = true
		r.wait = time.Duration(seconds * float64(time.Second))
	}
	return r
}

func TestConvergePGFailingChangeBacksOffAndRecordsTheError(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO wireguard_user_converge(user_id,baseline) SELECT id, jsonb_build_object('resource_id',resource_id,'username',username,'owner_id',owner_id) FROM user_accounts WHERE id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE wireguard_user_converge SET next_at=clock_timestamp()+interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	f.service.convergeFailed(f.ctx, a.ID, errors.New("node refused the policy"))
	r := readConverge(t, f, a.ID)
	if !r.exists || r.attempts != 1 || r.reason != "node refused the policy" || r.wait <= 0 {
		t.Fatalf("first failure not recorded with backoff: %+v", r)
	}
	if err := f.service.ConvergeDeferred(f.ctx); err != nil {
		t.Fatal(err)
	}
	if again := readConverge(t, f, a.ID); again.attempts != 1 {
		t.Fatal("retried before the backoff elapsed", again.attempts)
	}
	f.service.convergeFailed(f.ctx, a.ID, errors.New("node refused the policy"))
	if r = readConverge(t, f, a.ID); r.attempts != 2 || r.wait < time.Second {
		t.Fatalf("backoff did not grow: %+v", r)
	}
	for i := 0; i < 10; i++ {
		f.service.convergeFailed(f.ctx, a.ID, errors.New("node refused the policy"))
	}
	if r = readConverge(t, f, a.ID); r.attempts != 12 || r.wait < 4*time.Minute || r.wait > 5*time.Minute+time.Second {
		t.Fatalf("backoff not capped at five minutes: %+v", r)
	}
}

func TestConvergePGUnusableBaselineIsRebuiltFromTheCurrentUser(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	for _, bad := range []string{`{"policy":5}`, `{}`, `{"resource_id":"11111111-2222-4333-8444-555555555555","username":"other","owner_id":1}`} {
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO wireguard_user_converge(user_id,baseline) VALUES($1,$2::jsonb)`, a.ID, bad); err != nil {
			t.Fatal(err)
		}
		if err := convergeNow(t, f.pool, f.service); err != nil {
			t.Fatal(err)
		}
		if r := readConverge(t, f, a.ID); r.exists {
			t.Fatalf("unusable baseline %s kept retrying: %+v", bad, r)
		}
		if peer := f.peer(t, a, wgServicePGNodeOne); peer.State != "active" {
			t.Fatalf("baseline %s disturbed the live peer: %s", bad, peer.State)
		}
	}
}

func TestConvergePGWaitingOnTheNodeIsCappedAndANewEditRetriesAtOnce(t *testing.T) {
	f := wgServicePGSetup(t)
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	off := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	on := ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}
	a = mutationChange(t, f, a, mutationOperation(91), off).Account
	f.complete(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(92), on).Account
	r, err := f.service.Change(f.ctx, f.token, mutationOperation(93), a.ID, a.Revision, off)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if err := convergeNow(t, f.pool, f.service); err != nil {
			t.Fatal(err)
		}
	}
	row := readConverge(t, f, a.ID)
	if row.attempts != 8 || !strings.Contains(row.reason, "acknowledge") || row.wait > 11*time.Second {
		t.Fatalf("waiting on the node backed off too far or was not explained: %+v", row)
	}
	if _, err = f.service.Change(f.ctx, f.token, mutationOperation(94), a.ID, r.Account.Revision, on); err != nil {
		t.Fatal(err)
	}
	if row = readConverge(t, f, a.ID); row.attempts != 0 || row.wait > 0 {
		t.Fatalf("a newer edit did not reset the backoff: %+v", row)
	}
}
