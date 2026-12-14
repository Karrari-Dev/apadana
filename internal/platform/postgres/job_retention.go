package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const JobRetention = 14 * 24 * time.Hour

var jobRetentionSQL = []string{
	`DELETE FROM user_bulk_jobs WHERE id IN (SELECT id FROM user_bulk_jobs WHERE status IN ('completed','failed') AND coalesce(completed_at, created_at) < $1 LIMIT 1000)`,
	`DELETE FROM panel_backup_jobs WHERE id IN (SELECT id FROM panel_backup_jobs WHERE status IN ('completed','failed') AND coalesce(completed_at, created_at) < $1 LIMIT 1000)`,
	`DELETE FROM reseller_jobs WHERE id IN (SELECT id FROM reseller_jobs WHERE coalesce(completed_at, created_at) < $1 LIMIT 1000)`,
	`DELETE FROM node_jobs WHERE id IN (SELECT id FROM node_jobs WHERE status IN ('success','failed','cancelled') AND updated_at < $1 LIMIT 1000)`,
}

func RetainJobs(ctx context.Context, pool *pgxpool.Pool, now time.Time) (int64, error) {
	if pool == nil || ctx == nil {
		return 0, ErrInvalid
	}
	cutoff := now.Add(-JobRetention)
	var total int64
	for _, statement := range jobRetentionSQL {
		tag, err := pool.Exec(ctx, statement, cutoff)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
