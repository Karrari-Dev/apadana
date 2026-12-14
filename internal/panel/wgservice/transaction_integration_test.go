package wgservice

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func waitServicePGBlock(t *testing.T, f *wgServicePGFixture, pid int32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE cardinality(pg_blocking_pids(a.pid))>0 AND $1::integer=ANY(pg_blocking_pids(a.pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal("cannot observe private transaction blocker")
		}
		if blocked {
			return
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("private transaction blocker was not reached")
		}
	}
}

func TestShortTxPGCancellationRollsBackBlockedIntent(t *testing.T) {
	f := wgServicePGSetup(t)
	if _, err := f.pool.Exec(f.ctx, `CREATE TABLE intent_cancel_barrier(id integer PRIMARY KEY);INSERT INTO intent_cancel_barrier VALUES(1);CREATE FUNCTION intent_cancel_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM id FROM intent_cancel_barrier WHERE id=1 FOR UPDATE;RETURN NEW;END $$;CREATE TRIGGER intent_cancel_wait BEFORE INSERT ON user_wireguard_audit FOR EACH ROW EXECUTE FUNCTION intent_cancel_wait()`); err != nil {
		t.Fatal("cannot install private cancellation blocker")
	}
	blocker, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal("cannot begin private cancellation blocker")
	}
	defer blocker.Rollback(f.ctx)
	if _, err := blocker.Exec(f.ctx, `SELECT id FROM intent_cancel_barrier WHERE id=1 FOR UPDATE`); err != nil {
		t.Fatal("cannot hold private cancellation blocker")
	}
	before := mutationFullSnapshot(t, f)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := f.service.Create(ctx, f.token, wgServicePGOperation, wgServicePGInput())
		done <- err
	}()
	waitServicePGBlock(t, f, int32(blocker.Conn().PgConn().PID()))
	cancel()
	if blocker.Commit(f.ctx) != nil {
		t.Fatal("cannot release private cancellation blocker")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("blocked intent lost cancellation")
		}
	case <-f.ctx.Done():
		t.Fatal("cancelled intent did not join")
	}
	mutationUnchanged(t, f, before)
}

func TestShortTxPGCommitFailureRollsBackWholeIntent(t *testing.T) {
	f := wgServicePGSetup(t)
	_, err := f.pool.Exec(f.ctx, `CREATE TABLE lease_fixture_commit_guard(id integer UNIQUE DEFERRABLE INITIALLY DEFERRED);CREATE FUNCTION lease_fixture_bad_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO lease_fixture_commit_guard VALUES(1),(1);RETURN NEW;END $$;CREATE TRIGGER lease_fixture_bad_commit BEFORE INSERT ON user_wireguard_audit FOR EACH ROW EXECUTE FUNCTION lease_fixture_bad_commit()`)
	if err != nil {
		t.Fatal("cannot install private deferred commit failure")
	}
	before := mutationFullSnapshot(t, f)
	if _, err = f.service.Create(f.ctx, f.token, wgServicePGOperation, wgServicePGInput()); err == nil {
		t.Fatal("deferred commit failure was accepted")
	}
	mutationUnchanged(t, f, before)
}

func TestShortTxPGExportRevalidatesAfterOutsideTransactionCrypto(t *testing.T) {
	for _, kind := range []string{"user-revision", "session-revoke", "peer-refs"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			f.complete(t, wgServicePGNodeOne)
			initial := f.peer(t, a, wgServicePGNodeOne)
			atSecond, resume := make(chan struct{}), make(chan struct{})
			var acquires atomic.Int32
			cfg := f.pool.Config().Copy()
			cfg.BeforeAcquire = func(ctx context.Context, _ *pgx.Conn) bool {
				if acquires.Add(1) == 2 {
					close(atSecond)
					select {
					case <-resume:
					case <-ctx.Done():
						return false
					}
				}
				return true
			}
			measured, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal("cannot construct real export-boundary pool")
			}
			defer measured.Close()
			defer func() {
				select {
				case <-resume:
				default:
					close(resume)
				}
			}()
			f.service.pool = measured
			type result struct {
				out ExportResult
				err error
			}
			done := make(chan result, 1)
			go func() { out, err := f.service.Export(f.ctx, f.token, a.ID, 1); done <- result{out, err} }()
			select {
			case <-atSecond:
			case <-f.ctx.Done():
				t.Fatal("export did not reach its final transaction boundary")
			}
			want := ErrConflict
			switch kind {
			case "user-revision":
				note := "changed during outside-transaction export"
				f.change(t, a, users.Change{OperationID: mutationOperation(301), Note: users.Field[*string]{Present: true, Value: &note}})
			case "session-revoke":
				if f.identity.Logout(f.ctx, f.token) != nil {
					t.Fatal("cannot revoke synthetic export session")
				}
				want = ErrUnauthorized
			case "peer-refs":
				if _, err := f.service.Rekey(f.ctx, f.token, mutationOperation(302), a.ID, a.Revision, 1, initial.Generation, initial.Revision); err != nil {
					t.Fatal("cannot change synthetic peer references")
				}
				f.complete(t, wgServicePGNodeOne)
				f.complete(t, wgServicePGNodeOne)
			}
			close(resume)
			var got result
			select {
			case got = <-done:
			case <-f.ctx.Done():
				t.Fatal("export did not finish after final boundary")
			}
			if !errors.Is(got.err, want) || got.out.Content != "" || got.out.QRPayload != "" {
				t.Fatal("export returned sensitive stale data")
			}
		})
	}
}

func createDomainOnly(t *testing.T, f *wgServicePGFixture, input CreateInput) users.Account {
	t.Helper()
	intent := users.Intent{ResourceID: wgServicePGOperation, Username: input.Username, OwnerID: f.adminID, Note: input.Note, Tags: input.Tags, Policy: input.Policy, Active: input.Active, NodeIDs: []string{wgServicePGNodeOne}}
	var plan users.Plan
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { var err error; plan, err = f.users.CreateTx(f.ctx, tx, intent); return err })
	if err != nil {
		t.Fatal("cannot install synthetic domain-only create history")
	}
	return plan.After
}

func TestShortTxPGCreateReplayRequiresServiceProvenance(t *testing.T) {
	for _, kind := range []string{"orphan-domain", "empty-fake-audit", "other-user-command"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			input := wgServicePGInput()
			a := createDomainOnly(t, f, input)
			switch kind {
			case "empty-fake-audit":
				if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_wireguard_audit(operation_id,actor_id,user_id,kind,command_ids,command_digests) VALUES($1,$2,$3,'create','{}','{}')`, a.ResourceID, f.adminID, a.ID); err != nil {
					t.Fatal("cannot install synthetic incomplete service audit")
				}
			case "other-user-command":
				other := input
				other.Username = "DifferentServiceUser"
				otherID := mutationOperation(310)
				if _, err := f.service.Create(f.ctx, f.token, otherID, other); err != nil {
					t.Fatal("cannot prepare independent synthetic service command")
				}
				if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_wireguard_audit(operation_id,actor_id,user_id,kind,command_ids,command_digests) SELECT $1,$2,$3,'create',command_ids,command_digests FROM user_wireguard_audit WHERE operation_id=$4`, a.ResourceID, f.adminID, a.ID, otherID); err != nil {
					t.Fatal("cannot install synthetic unrelated command audit")
				}
			}
			before := mutationFullSnapshot(t, f)
			out, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
			if !errors.Is(err, ErrStorage) || out.Replay {
				t.Fatal("domain-only or invalid service audit masqueraded as committed service create")
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestShortTxPGKnownCreateReplayDoesNotPrepareCrypto(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	note := "later desired metadata"
	current := f.change(t, a, users.Change{OperationID: mutationOperation(320), Note: users.Field[*string]{Present: true, Value: &note}})

	f.service.box = new(secretbox.Box)
	before := mutationFullSnapshot(t, f)
	out, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if err != nil || !out.Replay || out.Account.ID != a.ID || out.Account.Revision != current.Revision {
		t.Fatal("known create retry regenerated material or returned obsolete desired state")
	}
	mutationUnchanged(t, f, before)
}
