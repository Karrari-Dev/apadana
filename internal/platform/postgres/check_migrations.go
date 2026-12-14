package postgres

import (
	"context"
	"errors"
	"time"

	"apadana.local/apadana/db/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrMigrationsNotReady = errors.New("database migrations are not ready")

func CheckMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil {
		return ErrMigrationsNotReady
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pool == nil {
		return ErrMigrationsNotReady
	}
	entries, err := migrations.Manifest()
	if err != nil || len(entries) == 0 {
		return ErrMigrationsNotReady
	}
	op, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	failure := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := op.Err(); err != nil {
			return err
		}
		return ErrMigrationsNotReady
	}
	rows, err := pool.Query(op, `SELECT name,sha256 FROM schema_migrations ORDER BY name COLLATE "C" LIMIT $1`, len(entries)+1)
	if err != nil {
		return failure()
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var name, sum string
		if err := rows.Scan(&name, &sum); err != nil || index >= len(entries) || name != entries[index].Name || sum != entries[index].SHA256 {
			return failure()
		}
		index++
	}
	if rows.Err() != nil || index != len(entries) {
		return failure()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := op.Err(); err != nil {
		return err
	}
	return nil
}
