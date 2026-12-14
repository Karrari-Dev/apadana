package postgres

import (
	"context"
	"fmt"

	"apadana.local/apadana/db/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	entries, err := migrations.Manifest()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name, sum := entry.Name, entry.SHA256
		err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(716853481561)"); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
				return err
			}
			var prior string
			err := tx.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name=$1`, name).Scan(&prior)
			if err == nil {
				if prior != sum {
					return fmt.Errorf("migration %s checksum mismatch", name)
				}
				return nil
			}
			if err != pgx.ErrNoRows {
				return err
			}
			body, err := migrations.Files.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
			_, err = tx.Exec(ctx, `INSERT INTO schema_migrations (name,sha256) VALUES ($1,$2)`, name, sum)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}
