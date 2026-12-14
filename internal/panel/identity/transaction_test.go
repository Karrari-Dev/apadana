package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestIdentityTransactionValidation(t *testing.T) {
	ctx := context.Background()
	s, _ := NewStore(new(pgxpool.Pool))
	if _, err := s.AuthenticateTx(ctx, nil, identityToken(1)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateTx(nil, nil, identityToken(1)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	var absent *Store
	if _, err := absent.AuthenticateTx(ctx, nil, identityToken(1)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestIdentityPGIntentLockSerializesLogout(t *testing.T) {
	s, pool, ctx := identityDatabase(t)
	expected := identitySetup(t, s, ctx)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	admin, err := s.AuthenticateTx(ctx, tx, identityToken(1))
	if err != nil || admin != expected.Admin {
		t.Fatal("intent authentication", err)
	}
	var holder int
	if err = tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Logout(ctx, identityToken(1)) }()
	deadline := time.Now().Add(3 * time.Second)
	blocked := false
	for time.Now().Before(deadline) {
		if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("logout bypassed current intent lock")
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal("logout after intent commit", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("logout did not resume")
	}
	next, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Rollback(ctx)
	if _, err = s.AuthenticateTx(ctx, next, identityToken(1)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked session authenticated", err)
	}
}

func TestIdentityPGIntentCurrentPolicyAndFailure(t *testing.T) {
	for name, sql := range map[string]string{"disabled": `UPDATE identity_admins SET enabled=false`, "epoch": `UPDATE identity_admins SET security_epoch=2`, "mfa": `UPDATE identity_admins SET mfa_enabled=true`} {
		t.Run(name, func(t *testing.T) {
			s, pool, ctx := identityDatabase(t)
			identitySetup(t, s, ctx)
			if _, err := pool.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			_, err = s.AuthenticateTx(ctx, tx, identityToken(1))
			want := ErrUnauthorized
			if name == "mfa" {
				want = ErrMFARequired
			}
			if !errors.Is(err, want) {
				t.Fatal("current policy ignored", err)
			}
		})
	}
}
