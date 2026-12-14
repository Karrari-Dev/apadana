package resellersvc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestResellerPortReservationIsLocked(t *testing.T) {
	pool, ctx := resellerDatabase(t)
	store, err := Open(pool, "http://127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := HashPassword(ctx, "ShopPass99")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, resellerPortLock); err != nil {
		t.Fatal(err)
	}
	panel, sub := 18021, 18022
	done := make(chan error, 1)
	go func() {
		_, err := store.Create(ctx, hash, Record{Username: "shoplock", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: &panel, SubPort: &sub})
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	waited := false
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatal("create finished while the port lock was held", err)
		default:
		}
		var waiting int
		if err = pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objid=$1`, int32(resellerPortLock)).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			waited = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !waited {
		t.Fatal("create did not wait for the port lock")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("create did not finish after the lock was released")
	}
}

func TestResellerListSurvivesAHugeVolume(t *testing.T) {
	pool, ctx := resellerDatabase(t)
	store, err := Open(pool, "http://127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := HashPassword(ctx, "ShopPass99")
	if err != nil {
		t.Fatal(err)
	}
	panel, sub := 18023, 18024
	item, err := store.Create(ctx, hash, Record{Username: "shophuge", Password: "ShopPass99", Protocols: []string{"l2tp"}, PanelPort: &panel, SubPort: &sub})
	if err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("9", 40)
	_, err = pool.Exec(ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
		VALUES (gen_random_uuid(), 'hugecapuser', $1, '{}', jsonb_build_object('volume_bytes', $2::text), true, false, 1, '\x01', decode(repeat('ab',32),'hex')),
		       (gen_random_uuid(), 'openuser', $1, '{}', '{}', true, false, 1, '\x01', decode(repeat('cd',32),'hex'))`, item.ID, huge)
	if err != nil {
		t.Fatal(err)
	}
	items, err := store.List(ctx)
	if err != nil || len(items) != 1 || items[0].Stats.Unlimited != 1 || items[0].Stats.Users != 2 {
		t.Fatal(err, items)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM user_accounts WHERE username='openuser'`); err != nil {
		t.Fatal(err)
	}
	poolBytes := int64(1)
	_, err = store.Update(ctx, item.ID, "", Record{TouchCap: true, Cap: true, TouchPool: true, Pool: &poolBytes, Protocols: []string{"l2tp"}, PanelPort: &panel, SubPort: &sub})
	if !errors.Is(err, ErrCapPool) {
		t.Fatal(err)
	}
}

func resellerDatabase(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file absent")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatal("invalid private DSN file")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("proof database is not isolated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	cfg.MaxConns = 4
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var entropy [4]byte
	_, _ = rand.Read(entropy[:])
	name := "apadana_go_test_reseller" + hex.EncodeToString(entropy[:])
	if _, err = control.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
		control.Close()
		cancel()
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		_, _ = control.Exec(context.Background(), `DROP DATABASE `+pgx.Identifier{name}.Sanitize())
		control.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		drop, done := context.WithTimeout(context.Background(), 20*time.Second)
		_, _ = control.Exec(drop, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid<>pg_backend_pid()`, name)
		_, _ = control.Exec(drop, `DROP DATABASE `+pgx.Identifier{name}.Sanitize())
		done()
		control.Close()
		cancel()
	})
	if err = postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool, ctx
}
