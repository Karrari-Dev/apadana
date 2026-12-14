package journal

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

type BillingFence struct {
	Lifetime                             string
	Sequence, UploadBytes, DownloadBytes int64
}

const billingSchemaSQL = `
CREATE TABLE billing_periods(
 period_id TEXT PRIMARY KEY NOT NULL CHECK(length(period_id)=36),
 user_id TEXT NOT NULL CHECK(length(user_id)=36),
 cutoff_upload INTEGER NOT NULL CHECK(cutoff_upload>=0),
 cutoff_download INTEGER NOT NULL CHECK(cutoff_download>=0),
 late_upload INTEGER NOT NULL CHECK(late_upload>=0),
 late_download INTEGER NOT NULL CHECK(late_download>=0),
 closed INTEGER NOT NULL CHECK(closed IN(0,1))
) STRICT;
CREATE UNIQUE INDEX billing_period_open ON billing_periods(user_id) WHERE closed=0;
CREATE TRIGGER billing_period_no_delete BEFORE DELETE ON billing_periods
BEGIN SELECT RAISE(ABORT,'billing period cannot be deleted'); END;
CREATE TRIGGER billing_period_immutable BEFORE UPDATE ON billing_periods
WHEN NEW.period_id IS NOT OLD.period_id OR NEW.user_id IS NOT OLD.user_id
 OR NEW.cutoff_upload<>OLD.cutoff_upload OR NEW.cutoff_download<>OLD.cutoff_download
 OR NEW.late_upload<OLD.late_upload OR NEW.late_download<OLD.late_download
 OR OLD.closed=1
BEGIN SELECT RAISE(ABORT,'billing period is immutable'); END;
CREATE TABLE billing_fences(
 period_id TEXT NOT NULL REFERENCES billing_periods(period_id),
 lifetime TEXT NOT NULL CHECK(length(lifetime)=36),
 fence_sequence INTEGER NOT NULL CHECK(fence_sequence>0),
 fence_upload INTEGER NOT NULL CHECK(fence_upload>=0),
 fence_download INTEGER NOT NULL CHECK(fence_download>=0),
 PRIMARY KEY(period_id,lifetime)
) STRICT;
CREATE TRIGGER billing_fence_no_update BEFORE UPDATE ON billing_fences
BEGIN SELECT RAISE(ABORT,'billing fence is immutable'); END;
CREATE TRIGGER billing_fence_no_delete BEFORE DELETE ON billing_fences
BEGIN SELECT RAISE(ABORT,'billing fence is immutable'); END;
`

func (s *Store) OpenBillingPeriod(ctx context.Context, user, periodID string) (out []BillingFence, err error) {
	if s == nil || ctx == nil || !command.ValidID(user) || !command.ValidID(periodID) {
		return nil, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var owner string
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM billing_periods WHERE period_id=?`, periodID).Scan(&owner)
	if err == nil {
		if owner != user {
			return nil, ErrConflict
		}
		out, err = readBillingFences(ctx, tx, periodID)
		if err != nil {
			return nil, err
		}
		return out, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var cutoffUp, cutoffDown int64
	err = tx.QueryRowContext(ctx, `SELECT upload_bytes,download_bytes FROM observed_user_totals WHERE user_id=?`, user).Scan(&cutoffUp, &cutoffDown)
	if errors.Is(err, sql.ErrNoRows) {
		cutoffUp, cutoffDown = 0, 0
	} else if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT lifetime,latest_sequence,latest_up,latest_down FROM counter_spool WHERE user_id=? ORDER BY lifetime`, user)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fence BillingFence
		if err = rows.Scan(&fence.Lifetime, &fence.Sequence, &fence.UploadBytes, &fence.DownloadBytes); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, fence)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if _, err = tx.ExecContext(ctx, `UPDATE billing_periods SET closed=1 WHERE user_id=? AND closed=0`, user); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO billing_periods(period_id,user_id,cutoff_upload,cutoff_download,late_upload,late_download,closed) VALUES(?,?,?,?,0,0,0)`, periodID, user, cutoffUp, cutoffDown); err != nil {
		return nil, err
	}
	for _, fence := range out {
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_fences(period_id,lifetime,fence_sequence,fence_upload,fence_download) VALUES(?,?,?,?,?)`, periodID, fence.Lifetime, fence.Sequence, fence.UploadBytes, fence.DownloadBytes); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

func readBillingFences(ctx context.Context, tx *sql.Tx, periodID string) ([]BillingFence, error) {
	rows, err := tx.QueryContext(ctx, `SELECT lifetime,fence_sequence,fence_upload,fence_download FROM billing_fences WHERE period_id=? ORDER BY lifetime`, periodID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BillingFence
	for rows.Next() {
		var fence BillingFence
		if err = rows.Scan(&fence.Lifetime, &fence.Sequence, &fence.UploadBytes, &fence.DownloadBytes); err != nil {
			return nil, err
		}
		out = append(out, fence)
	}
	return out, rows.Err()
}

func (s *Store) noteLateTx(ctx context.Context, tx *sql.Tx, user, lifetime string, previous, next accounting.Sample) error {
	var period string
	var sequence, upload, download int64
	err := tx.QueryRowContext(ctx, `SELECT p.period_id,COALESCE(f.fence_sequence,0),COALESCE(f.fence_upload,0),COALESCE(f.fence_download,0)
 FROM billing_periods p LEFT JOIN billing_fences f ON f.period_id=p.period_id AND f.lifetime=?
 WHERE p.user_id=? AND p.closed=0`, lifetime, user).Scan(&period, &sequence, &upload, &download)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var fence *accounting.Fence
	if sequence > 0 {
		fence = &accounting.Fence{Sequence: sequence, UploadBytes: upload, DownloadBytes: download}
	}
	late, err := accounting.Classify(&previous, next, fence)
	if err != nil {
		return err
	}
	delta := accounting.Credit{UploadBytes: next.UploadBytes - previous.UploadBytes, DownloadBytes: next.DownloadBytes - previous.DownloadBytes}
	if accounting.ExcludedAfterReset("wireguard", delta) {
		late = delta
	}
	if late == (accounting.Credit{}) {
		return nil
	}
	if late.UploadBytes > math.MaxInt64 || late.DownloadBytes > math.MaxInt64 {
		return ErrCounterOverflow
	}
	result, err := tx.ExecContext(ctx, `UPDATE billing_periods SET late_upload=late_upload+?,late_download=late_download+? WHERE period_id=? AND closed=0 AND late_upload<=? AND late_download<=?`, late.UploadBytes, late.DownloadBytes, period, math.MaxInt64-late.UploadBytes, math.MaxInt64-late.DownloadBytes)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Store) ReadPeriodUsage(ctx context.Context, user, epoch string) (out accounting.Credit, err error) {
	defer func() {
		if err != nil {
			out = accounting.Credit{}
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(user) || !command.ValidID(epoch) {
		return out, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	total, _, err := s.policyTotalTx(ctx, tx, user, epoch)
	if err != nil {
		return accounting.Credit{}, err
	}
	var cutoffUp, cutoffDown, lateUp, lateDown int64
	err = tx.QueryRowContext(ctx, `SELECT cutoff_upload,cutoff_download,late_upload,late_download FROM billing_periods WHERE user_id=? AND closed=0`, user).Scan(&cutoffUp, &cutoffDown, &lateUp, &lateDown)
	excluded := accounting.Credit{}
	if err == nil {
		if cutoffUp > math.MaxInt64-lateUp || cutoffDown > math.MaxInt64-lateDown {
			return accounting.Credit{}, ErrCounterOverflow
		}
		excluded = accounting.Credit{UploadBytes: cutoffUp + lateUp, DownloadBytes: cutoffDown + lateDown}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return accounting.Credit{}, err
	}
	out, err = accounting.PeriodUsage(accounting.Credit{UploadBytes: total.UploadBytes, DownloadBytes: total.DownloadBytes}, excluded)
	if err != nil {
		return accounting.Credit{}, err
	}
	return out, tx.Commit()
}
