package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCheckMigrationsInputFailsClosed(t *testing.T) {
	if err := CheckMigrations(nil, nil); err != ErrMigrationsNotReady {
		t.Fatal("nil readiness context")
	}
	if err := CheckMigrations(context.Background(), nil); err != ErrMigrationsNotReady {
		t.Fatal("nil readiness pool")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CheckMigrations(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("readiness lost caller cancellation")
	}
}

func migrationMetadata(t *testing.T, ctx context.Context, pool *pgxpool.Pool) []byte {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT name,sha256,xmin::text,applied_at::text FROM schema_migrations ORDER BY name COLLATE "C"`)
	if err != nil {
		t.Fatal("synthetic migration metadata snapshot")
	}
	defer rows.Close()
	var values [][4]string
	for rows.Next() {
		var v [4]string
		if rows.Scan(&v[0], &v[1], &v[2], &v[3]) != nil {
			t.Fatal("synthetic metadata scan")
		}
		values = append(values, v)
	}
	if rows.Err() != nil {
		t.Fatal("synthetic metadata rows")
	}
	out, err := json.Marshal(values)
	if err != nil {
		t.Fatal("synthetic metadata encode")
	}
	return out
}

func TestCheckMigrationsPGReadyUsesReadOnlyConnection(t *testing.T) {
	pool, ctx := database(t)
	before := migrationMetadata(t, ctx, pool)
	cfg := pool.Config().Copy()
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	readonly, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("synthetic read-only connection")
	}
	defer readonly.Close()
	var isReadOnly string
	if readonly.QueryRow(ctx, `SHOW transaction_read_only`).Scan(&isReadOnly) != nil || isReadOnly != "on" {
		t.Fatal("fixture is not actually read-only")
	}
	if err := CheckMigrations(ctx, readonly); err != nil {
		t.Fatal("matching schema rejected on read-only connection")
	}
	if after := migrationMetadata(t, ctx, pool); string(after) != string(before) {
		t.Fatal("readiness changed metadata/xmin/applied timestamps")
	}
}

func TestCheckMigrationsPGMissingTableIsNotCreated(t *testing.T) {
	pool, ctx := databaseEmpty(t)
	if err := CheckMigrations(ctx, pool); err != ErrMigrationsNotReady {
		t.Fatal("missing migration table accepted")
	}
	var exists bool
	if pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists) != nil || exists {
		t.Fatal("readiness created metadata/table or query failed")
	}
}

func TestCheckMigrationsPGDetectsEveryMetadataDrift(t *testing.T) {
	pool, ctx := database(t)
	var first, middle, last, firstSHA, middleSHA, lastSHA string
	if pool.QueryRow(ctx, `SELECT name,sha256 FROM schema_migrations ORDER BY name COLLATE "C" LIMIT 1`).Scan(&first, &firstSHA) != nil || pool.QueryRow(ctx, `SELECT name,sha256 FROM schema_migrations ORDER BY name COLLATE "C" DESC LIMIT 1`).Scan(&last, &lastSHA) != nil {
		t.Fatal("synthetic metadata endpoints")
	}
	if pool.QueryRow(ctx, `SELECT name,sha256 FROM schema_migrations ORDER BY name COLLATE "C" OFFSET 6 LIMIT 1`).Scan(&middle, &middleSHA) != nil {
		t.Fatal("synthetic metadata middle")
	}
	for _, kind := range []string{"missing-first", "missing-last", "extra-earlier", "extra-later", "changed-digest", "changed-middle-digest", "changed-last-digest", "uppercase-digest", "renamed-first"} {
		t.Run(kind, func(t *testing.T) {
			var alter string
			var args []any
			switch kind {
			case "missing-first":
				alter = `DELETE FROM schema_migrations WHERE name=$1`
				args = []any{first}
			case "missing-last":
				alter = `DELETE FROM schema_migrations WHERE name=$1`
				args = []any{last}
			case "extra-earlier":
				alter = `INSERT INTO schema_migrations(name,sha256) VALUES('0000_unexpected.sql',$1)`
				args = []any{strings.Repeat("0", 64)}
			case "extra-later":
				alter = `INSERT INTO schema_migrations(name,sha256) VALUES('9999_unexpected.sql',$1)`
				args = []any{strings.Repeat("0", 64)}
			case "changed-digest":
				alter = `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`
				args = []any{strings.Repeat("0", 64), first}
			case "changed-middle-digest":
				alter = `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`
				args = []any{strings.Repeat("0", 64), middle}
			case "changed-last-digest":
				alter = `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`
				args = []any{strings.Repeat("0", 64), last}
			case "uppercase-digest":
				alter = `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`
				args = []any{strings.ToUpper(firstSHA), first}
			case "renamed-first":
				alter = `UPDATE schema_migrations SET name='0000_renamed.sql' WHERE name=$1`
				args = []any{first}
			}
			if _, err := pool.Exec(ctx, alter, args...); err != nil {
				t.Fatal("synthetic metadata mutation")
			}
			before := migrationMetadata(t, ctx, pool)
			if err := CheckMigrations(ctx, pool); err != ErrMigrationsNotReady || strings.Contains(err.Error(), first) {
				t.Fatal("metadata drift accepted or storage detail leaked")
			}
			if after := migrationMetadata(t, ctx, pool); string(after) != string(before) {
				t.Fatal("readiness repaired/mutated a rejected fixture")
			}
			switch kind {
			case "missing-first":
				_, err := pool.Exec(ctx, `INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)`, first, firstSHA)
				if err != nil {
					t.Fatal("synthetic first restoration")
				}
			case "missing-last":
				_, err := pool.Exec(ctx, `INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)`, last, lastSHA)
				if err != nil {
					t.Fatal("synthetic last restoration")
				}
			case "extra-earlier", "extra-later":
				if _, err := pool.Exec(ctx, `DELETE FROM schema_migrations WHERE name IN ('0000_unexpected.sql','9999_unexpected.sql')`); err != nil {
					t.Fatal("synthetic extra restoration")
				}
			case "changed-digest", "uppercase-digest":
				if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`, firstSHA, first); err != nil {
					t.Fatal("synthetic digest restoration")
				}
			case "changed-middle-digest":
				if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`, middleSHA, middle); err != nil {
					t.Fatal("synthetic middle digest restoration")
				}
			case "changed-last-digest":
				if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET sha256=$1 WHERE name=$2`, lastSHA, last); err != nil {
					t.Fatal("synthetic last digest restoration")
				}
			case "renamed-first":
				if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET name=$1 WHERE name='0000_renamed.sql'`, first); err != nil {
					t.Fatal("synthetic name restoration")
				}
			}
			if err := CheckMigrations(ctx, pool); err != nil {
				t.Fatal("restored fixture did not become ready")
			}
		})
	}
}

func TestCheckMigrationsPGMalformedTableIsSanitized(t *testing.T) {
	for _, kind := range []string{"missing-column", "null-values", "duplicate-rows"} {
		t.Run(kind, func(t *testing.T) {
			var pool *pgxpool.Pool
			var ctx context.Context
			if kind == "duplicate-rows" {
				pool, ctx = database(t)
			} else {
				pool, ctx = databaseEmpty(t)
			}
			switch kind {
			case "missing-column":
				if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(name text)`); err != nil {
					t.Fatal("synthetic malformed table")
				}
			case "null-values":
				if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(name text,sha256 text);INSERT INTO schema_migrations VALUES(NULL,NULL)`); err != nil {
					t.Fatal("synthetic nullable table")
				}
			case "duplicate-rows":
				if _, err := pool.Exec(ctx, `ALTER TABLE schema_migrations DROP CONSTRAINT schema_migrations_pkey;INSERT INTO schema_migrations(name,sha256) SELECT name,sha256 FROM schema_migrations ORDER BY name LIMIT 1`); err != nil {
					t.Fatal("synthetic duplicate table")
				}
			}
			if err := CheckMigrations(ctx, pool); err != ErrMigrationsNotReady {
				t.Fatal("malformed metadata escaped fixed sentinel")
			}
		})
	}
}

func TestCheckMigrationsPGContextAndClosedPool(t *testing.T) {
	pool, ctx := database(t)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal("synthetic table lock transaction")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, `LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal("synthetic exclusive metadata lock")
	}
	deadline, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	err = CheckMigrations(deadline, pool)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("blocked read lost caller deadline")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("synthetic metadata unlock")
	}
	if err := CheckMigrations(ctx, pool); err != nil {
		t.Fatal("readiness after bounded lock recovery")
	}
	pool.Close()
	if err := CheckMigrations(ctx, pool); err != ErrMigrationsNotReady {
		t.Fatal("closed pool did not fail fixed/sanitized")
	}
}
