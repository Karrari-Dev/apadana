//go:build linux

package panelapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type seatTrace struct{ calls atomic.Int64 }

func (s *seatTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	s.calls.Add(1)
	return ctx
}

func (s *seatTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func seatDatabase(t *testing.T) (*pgxpool.Config, *pgxpool.Pool, context.Context) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file absent")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !strings.HasPrefix(cfg.ConnConfig.Database, "apadana_go_test") || !strings.HasPrefix(cfg.ConnConfig.Host, "/") {
		t.Skip("seat test needs an isolated unix-socket test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	var entropy [8]byte
	_, _ = rand.Read(entropy[:])
	schema := pgx.Identifier{"seat_" + hex.EncodeToString(entropy[:])}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = strings.Trim(schema, `"`)
	admin, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Close()
		_, _ = control.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		control.Close()
	})
	if err = postgres.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	var adminID int64
	if err = admin.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('SeatAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
		VALUES (gen_random_uuid(), 'seatuser', $1, '{}', '{"connection_mode":"strict","max_connections":1}', true, false, 1, '\x01', decode(repeat('cd',32),'hex'))`, adminID); err != nil {
		t.Fatal(err)
	}
	return cfg, admin, ctx
}

func oldSeatPool(ctx context.Context, cfg *pgxpool.Config, user string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	var sameUser, unixSocket bool
	if err = pool.QueryRow(ctx, `SELECT current_user=$1 AND session_user=$1,inet_server_addr() IS NULL`, user).Scan(&sameUser, &unixSocket); err != nil || !sameUser || !unixSocket {
		pool.Close()
		return nil, ErrStorage
	}
	if err = postgres.CheckMigrations(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func TestSeatPoolChecksIdentityAndSchemaInOneQuery(t *testing.T) {
	cfg, admin, ctx := seatDatabase(t)
	user := cfg.ConnConfig.User
	hold := func(open func(context.Context, *pgxpool.Config, string) (*pgxpool.Pool, error), instance string) (bool, int64) {
		t.Helper()
		c := cfg.Copy()
		trace := &seatTrace{}
		c.ConnConfig.Tracer = trace
		pool, err := open(ctx, c, user)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		svc, err := nodesvc.New(pool)
		if err != nil {
			t.Fatal(err)
		}
		held, err := svc.HoldSeat(ctx, 1, "seatuser", "openvpn", instance)
		if err != nil {
			t.Fatal(err)
		}
		return held, trace.calls.Load()
	}
	if held, _ := hold(openSeatPool, "s1"); !held {
		t.Fatal("first seat refused")
	}
	held, newCalls := hold(openSeatPool, "s1")
	if !held {
		t.Fatal("held seat refused")
	}
	if held, _ = hold(openSeatPool, "s2"); held {
		t.Fatal("seat over max_connections 1 granted")
	}
	_, oldCalls := hold(oldSeatPool, "s1")
	t.Logf("statements per repeat hold: old path %d, seat pool %d", oldCalls, newCalls)
	if newCalls != 2 {
		t.Fatalf("seat pool used %d statements", newCalls)
	}
	const rounds = 100
	measure := func(open func(context.Context, *pgxpool.Config, string) (*pgxpool.Pool, error)) time.Duration {
		start := time.Now()
		for range rounds {
			if held, _ := hold(open, "s1"); !held {
				t.Fatal("repeat hold refused")
			}
		}
		return time.Since(start) / rounds
	}
	oldTime, newTime := measure(oldSeatPool), measure(openSeatPool)
	t.Logf("connect + verify + hold: old path %v per call, seat pool %v per call", oldTime, newTime)
	wrong := cfg.Copy()
	if pool, err := openSeatPool(ctx, wrong, "someone_else"); err == nil {
		pool.Close()
		t.Fatal("a different database user was accepted")
	}
	for _, tamper := range []string{
		`UPDATE schema_migrations SET sha256=repeat('0',64) WHERE name=(SELECT name FROM schema_migrations ORDER BY name LIMIT 1 OFFSET 3)`,
		`DELETE FROM schema_migrations WHERE name=(SELECT max(name) FROM schema_migrations)`,
		`INSERT INTO schema_migrations(name, sha256) VALUES ('9999_extra.sql', repeat('0',64))`,
	} {
		if _, err := admin.Exec(ctx, `CREATE TABLE IF NOT EXISTS seat_backup AS SELECT * FROM schema_migrations`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, tamper); err != nil {
			t.Fatal(err)
		}
		pool, openErr := openSeatPool(ctx, cfg.Copy(), user)
		if openErr == nil {
			pool.Close()
		}
		oldPool, oldErr := oldSeatPool(ctx, cfg.Copy(), user)
		if oldErr == nil {
			oldPool.Close()
		}
		if _, err := admin.Exec(ctx, `DELETE FROM schema_migrations; INSERT INTO schema_migrations SELECT * FROM seat_backup; DROP TABLE seat_backup`); err != nil {
			t.Fatal(err)
		}
		if openErr == nil || oldErr == nil {
			t.Fatalf("%s: seat pool err=%v, old check err=%v", tamper, openErr, oldErr)
		}
	}
	if pool, err := openSeatPool(ctx, cfg.Copy(), user); err != nil {
		t.Fatalf("restored schema refused: %v", err)
	} else {
		pool.Close()
	}
}
