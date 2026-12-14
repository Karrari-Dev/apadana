package backup

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Job struct {
	ID        string
	Owner     int64
	Type      string
	Status    string
	BackupID  string
	Error     string
	Result    json.RawMessage
	Created   time.Time
	Completed *time.Time
}

const CloseOpenJobsSQL = "UPDATE public.panel_backup_jobs SET status='failed', error_message='interrupted', completed_at=clock_timestamp() WHERE completed_at IS NULL;\n"

func FailOpen(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil || ctx == nil {
		return ErrFailed
	}
	_, err := pool.Exec(ctx, `UPDATE panel_backup_jobs SET status='failed', error_message='interrupted', completed_at=clock_timestamp() WHERE completed_at IS NULL`)
	return err
}

func FailStale(ctx context.Context, pool *pgxpool.Pool, before time.Time) error {
	if pool == nil || ctx == nil {
		return ErrFailed
	}
	_, err := pool.Exec(ctx, `UPDATE panel_backup_jobs SET status='failed', error_message='interrupted', completed_at=clock_timestamp() WHERE completed_at IS NULL AND created_at < $1`, before)
	return err
}

func Busy(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var n int
	err := pool.QueryRow(ctx, `SELECT count(*) FROM panel_backup_jobs WHERE completed_at IS NULL`).Scan(&n)
	return n > 0, err
}

func Insert(ctx context.Context, pool *pgxpool.Pool, id string, owner int64, kind, backupID string) error {
	_, err := pool.Exec(ctx, `INSERT INTO panel_backup_jobs (id, owner_id, job_type, status, backup_id) VALUES ($1::uuid, $2, $3, 'pending', $4)`, id, owner, kind, backupID)
	return err
}

func MarkRunning(ctx context.Context, pool *pgxpool.Pool, id string) error {
	_, err := pool.Exec(ctx, `UPDATE panel_backup_jobs SET status='running' WHERE id=$1::uuid AND completed_at IS NULL`, id)
	return err
}

func Finish(ctx context.Context, pool *pgxpool.Pool, id, status, message string, result any) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if message == "" {
		_, err = pool.Exec(ctx, `UPDATE panel_backup_jobs SET status=$2, result=$3::jsonb, completed_at=clock_timestamp() WHERE id=$1::uuid`, id, status, body)
		return err
	}
	_, err = pool.Exec(ctx, `UPDATE panel_backup_jobs SET status=$2, error_message=$3, result=$4::jsonb, completed_at=clock_timestamp() WHERE id=$1::uuid`, id, status, message, body)
	return err
}

func FinishOwned(ctx context.Context, pool *pgxpool.Pool, id string, owner int64, kind, backupID, status, message string, result any) error {
	if err := Finish(ctx, pool, id, status, message, result); err != nil {
		return err
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM panel_backup_jobs WHERE id=$1::uuid`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, `INSERT INTO panel_backup_jobs (id, owner_id, job_type, status, backup_id, error_message, result, completed_at) VALUES ($1::uuid, $2, $3, $4, NULLIF($5,''), NULLIF($6,''), $7::jsonb, clock_timestamp())`, id, owner, kind, status, backupID, message, body)
	return err
}

func Load(ctx context.Context, pool *pgxpool.Pool, id string, owner int64) (Job, error) {
	var job Job
	var backup *string
	var message *string
	var done *time.Time
	err := pool.QueryRow(ctx, `SELECT id::text, owner_id, job_type, status, backup_id, error_message, result, created_at, completed_at FROM panel_backup_jobs WHERE id=$1::uuid AND owner_id=$2`, id, owner).Scan(&job.ID, &job.Owner, &job.Type, &job.Status, &backup, &message, &job.Result, &job.Created, &done)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, osNotFound{}
	}
	if err != nil {
		return Job{}, err
	}
	if backup != nil {
		job.BackupID = *backup
	}
	if message != nil {
		job.Error = *message
	}
	job.Completed = done
	if len(job.Result) == 0 {
		job.Result = []byte(`{}`)
	}
	return job, nil
}

type osNotFound struct{}

func (osNotFound) Error() string { return "backup not found" }

func Missing(err error) bool {
	_, ok := err.(osNotFound)
	return ok
}
