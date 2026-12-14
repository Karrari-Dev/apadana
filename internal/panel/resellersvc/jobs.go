package resellersvc

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type Job struct {
	ID        string     `json:"job_id"`
	Reseller  int64      `json:"reseller_id"`
	Username  string     `json:"reseller_username"`
	Status    string     `json:"status"`
	Target    int64      `json:"target_count"`
	Processed int64      `json:"processed_count"`
	Failed    int64      `json:"failed_count"`
	Error     *string    `json:"error_message"`
	Created   time.Time  `json:"created_at"`
	Completed *time.Time `json:"completed_at"`
}

func (s *Store) Users(ctx context.Context, id int64) ([][2]int64, string, error) {
	var username string
	err := s.pool.QueryRow(ctx, `SELECT a.username FROM resellers r JOIN identity_admins a ON a.id=r.id WHERE r.id=$1`, id).Scan(&username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", ErrAbsent
		}
		return nil, "", err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, revision FROM user_accounts WHERE owner_id=$1 AND NOT deleted ORDER BY id`, id)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := [][2]int64{}
	for rows.Next() {
		var user, revision int64
		if err = rows.Scan(&user, &revision); err != nil {
			return nil, "", err
		}
		out = append(out, [2]int64{user, revision})
	}
	return out, username, rows.Err()
}

func (s *Store) FinishDelete(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM resellers WHERE id=$1`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE identity_admins SET enabled=false WHERE id=$1 AND role='reseller'`, id)
		return err
	})
}

func (s *Store) SaveJob(ctx context.Context, job Job) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO reseller_jobs(id,reseller_id,username,status,target_count,processed_count,failed_count,error_message,completed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, job.ID, job.Reseller, job.Username, job.Status, job.Target, job.Processed, job.Failed, job.Error, job.Completed)
	return err
}

func (s *Store) Job(ctx context.Context, id string) (Job, error) {
	var job Job
	err := s.pool.QueryRow(ctx, `SELECT id::text, reseller_id, username, status, target_count, processed_count, failed_count, error_message, created_at, completed_at FROM reseller_jobs WHERE id=$1`, id).Scan(&job.ID, &job.Reseller, &job.Username, &job.Status, &job.Target, &job.Processed, &job.Failed, &job.Error, &job.Created, &job.Completed)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrAbsent
	}
	return job, err
}
