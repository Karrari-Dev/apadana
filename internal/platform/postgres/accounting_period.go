package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/accounting"
	"github.com/jackc/pgx/v5"
)

var ErrBillingConflict = errors.New("billing period conflicts with the stored cutoff")

type BillingFence struct {
	Lifetime string
	Fence    accounting.Fence
}

type billingLate struct {
	UserID        string `json:"user_id"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
}

func (s *AccountingStore) OpenBillingPeriod(ctx context.Context, userID, periodID string, fences []BillingFence) error {
	if s == nil || ctx == nil || !validID(userID) || !validID(periodID) || len(fences) > 256 {
		return accounting.ErrInvalid
	}
	seen := make(map[string]BillingFence, len(fences))
	for _, fence := range fences {
		if !validBillingLifetime(fence.Lifetime) || !fence.Fence.Valid() {
			return accounting.ErrInvalid
		}
		if _, ok := seen[fence.Lifetime]; ok {
			return accounting.ErrInvalid
		}
		seen[fence.Lifetime] = fence
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var owner string
		err := tx.QueryRow(ctx, `SELECT user_id::text FROM accounting_billing_periods WHERE period_id=$1`, periodID).Scan(&owner)
		if err == nil {
			if owner != userID {
				return ErrBillingConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT lifetime,sequence,upload_bytes,download_bytes FROM accounting_lifetimes WHERE user_id=$1 ORDER BY lifetime COLLATE "C" FOR UPDATE`, userID)
		if err != nil {
			return err
		}
		checkpoints := map[string]accounting.Sample{}
		for rows.Next() {
			var sample accounting.Sample
			if err = rows.Scan(&sample.Lifetime, &sample.Sequence, &sample.UploadBytes, &sample.DownloadBytes); err != nil {
				rows.Close()
				return err
			}
			checkpoints[sample.Lifetime] = sample
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		var cutoff accounting.Credit
		const readTotal = `SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1 FOR UPDATE`
		err = tx.QueryRow(ctx, readTotal, userID).Scan(&cutoff.UploadBytes, &cutoff.DownloadBytes)
		if errors.Is(err, pgx.ErrNoRows) && len(checkpoints) == 0 && len(seen) == 0 {
			if _, err = tx.Exec(ctx, `INSERT INTO accounting_user_totals(user_id)
SELECT resource_id FROM user_accounts WHERE resource_id=$1 AND NOT deleted
ON CONFLICT (user_id) DO NOTHING`, userID); err != nil {
				return err
			}
			err = tx.QueryRow(ctx, readTotal, userID).Scan(&cutoff.UploadBytes, &cutoff.DownloadBytes)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccountingInvariant
		}
		if err != nil {
			return err
		}
		stored := map[string]accounting.Fence{}
		if len(seen) == 0 {
			for lifetime, sample := range checkpoints {
				stored[lifetime] = accounting.Fence{Sequence: sample.Sequence, UploadBytes: sample.UploadBytes, DownloadBytes: sample.DownloadBytes}
			}
		} else {
			for lifetime, fence := range seen {
				sample, ok := checkpoints[lifetime]
				if !ok || fence.Fence.Sequence < sample.Sequence || fence.Fence.UploadBytes < sample.UploadBytes || fence.Fence.DownloadBytes < sample.DownloadBytes {
					return ErrBillingConflict
				}
				stored[lifetime] = fence.Fence
			}
		}
		if _, err = tx.Exec(ctx, `UPDATE accounting_billing_periods SET closed_at=clock_timestamp() WHERE user_id=$1 AND closed_at IS NULL`, userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO accounting_billing_periods(period_id,user_id,cutoff_upload_bytes,cutoff_download_bytes) VALUES($1,$2,$3,$4)`, periodID, userID, cutoff.UploadBytes, cutoff.DownloadBytes); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO accounting_protocol_periods (period_id,protocol,cutoff_upload_bytes,cutoff_download_bytes)
 SELECT $1,protocol,upload_bytes,download_bytes FROM accounting_protocol_totals WHERE user_id=$2`, periodID, userID); err != nil {
			return err
		}
		for _, lifetime := range sortedLifetimes(stored) {
			fence := stored[lifetime]
			if _, err = tx.Exec(ctx, `INSERT INTO accounting_billing_fences(period_id,lifetime,fence_sequence,fence_upload_bytes,fence_download_bytes) VALUES($1,$2,$3,$4,$5)`, periodID, lifetime, fence.Sequence, fence.UploadBytes, fence.DownloadBytes); err != nil {
				return err
			}
		}
		return nil
	})
}

func validBillingLifetime(value string) bool {
	return value != "" && len(value) <= 256 && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func sortedLifetimes(fences map[string]accounting.Fence) []string {
	out := make([]string, 0, len(fences))
	for lifetime := range fences {
		out = append(out, lifetime)
	}

	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func loadBillingFences(ctx context.Context, tx pgx.Tx, lifetimes []string) (map[string]accounting.Fence, error) {
	rows, err := tx.Query(ctx, `SELECT f.lifetime,f.fence_sequence,f.fence_upload_bytes,f.fence_download_bytes
 FROM accounting_billing_fences f
 JOIN accounting_billing_periods p ON p.period_id=f.period_id AND p.closed_at IS NULL
 WHERE f.lifetime=ANY($1::text[])
 ORDER BY f.lifetime COLLATE "C" FOR UPDATE OF p`, lifetimes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]accounting.Fence{}
	for rows.Next() {
		var lifetime string
		var fence accounting.Fence
		if err = rows.Scan(&lifetime, &fence.Sequence, &fence.UploadBytes, &fence.DownloadBytes); err != nil {
			return nil, err
		}
		if _, ok := out[lifetime]; ok {
			return nil, ErrBillingConflict
		}
		out[lifetime] = fence
	}
	return out, rows.Err()
}

func applyBillingLate(ctx context.Context, tx pgx.Tx, late map[string]accounting.Credit) error {
	if len(late) == 0 {
		return nil
	}
	body, err := json.Marshal(lateCredits(late))
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE accounting_billing_periods p
 SET late_upload_bytes=p.late_upload_bytes+v.upload_bytes, late_download_bytes=p.late_download_bytes+v.download_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid,upload_bytes bigint,download_bytes bigint)
 WHERE p.user_id=v.user_id AND p.closed_at IS NULL`, body)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(late)) {
		return ErrBillingConflict
	}
	return nil
}

func applyProtocolBillingLate(ctx context.Context, tx pgx.Tx, late []totalCredit) error {
	if len(late) == 0 {
		return nil
	}
	body, err := json.Marshal(late)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO accounting_protocol_periods (period_id,protocol,late_upload_bytes,late_download_bytes)
 SELECT p.period_id,v.protocol,v.upload_bytes,v.download_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid,protocol text,upload_bytes bigint,download_bytes bigint)
 JOIN accounting_billing_periods p ON p.user_id=v.user_id AND p.closed_at IS NULL
 ON CONFLICT (period_id,protocol) DO UPDATE SET
 late_upload_bytes=accounting_protocol_periods.late_upload_bytes+EXCLUDED.late_upload_bytes,
 late_download_bytes=accounting_protocol_periods.late_download_bytes+EXCLUDED.late_download_bytes`, body)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(late)) {
		return ErrBillingConflict
	}
	return nil
}

type LiveResetMark struct {
	OpenVPN accounting.Credit
	Cisco   accounting.Credit
}

func (s *AccountingStore) SaveLiveResetMark(ctx context.Context, userID string, openVPN, cisco accounting.Credit) error {
	if s == nil || ctx == nil || !validID(userID) || openVPN.UploadBytes < 0 || openVPN.DownloadBytes < 0 || cisco.UploadBytes < 0 || cisco.DownloadBytes < 0 {
		return accounting.ErrInvalid
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO accounting_live_reset_marks(user_id,openvpn_upload_bytes,openvpn_download_bytes,cisco_upload_bytes,cisco_download_bytes)
VALUES($1,$2,$3,$4,$5)
ON CONFLICT(user_id) DO UPDATE SET openvpn_upload_bytes=EXCLUDED.openvpn_upload_bytes,openvpn_download_bytes=EXCLUDED.openvpn_download_bytes,cisco_upload_bytes=EXCLUDED.cisco_upload_bytes,cisco_download_bytes=EXCLUDED.cisco_download_bytes`, userID, openVPN.UploadBytes, openVPN.DownloadBytes, cisco.UploadBytes, cisco.DownloadBytes)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrAccountingInvariant
	}
	return nil
}

func (s *AccountingStore) LoadLiveResetMarks(ctx context.Context) (map[string]LiveResetMark, error) {
	if s == nil || ctx == nil {
		return nil, accounting.ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT m.user_id::text,m.openvpn_upload_bytes,m.openvpn_download_bytes,m.cisco_upload_bytes,m.cisco_download_bytes
FROM accounting_live_reset_marks m
JOIN accounting_billing_periods p ON p.user_id=m.user_id AND p.closed_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]LiveResetMark{}
	for rows.Next() {
		var userID string
		var mark LiveResetMark
		if err = rows.Scan(&userID, &mark.OpenVPN.UploadBytes, &mark.OpenVPN.DownloadBytes, &mark.Cisco.UploadBytes, &mark.Cisco.DownloadBytes); err != nil {
			return nil, err
		}
		if _, ok := out[userID]; ok {
			return nil, ErrBillingConflict
		}
		out[userID] = mark
	}
	return out, rows.Err()
}

func lateCredits(late map[string]accounting.Credit) []billingLate {
	out := make([]billingLate, 0, len(late))
	for user, credit := range late {
		out = append(out, billingLate{UserID: user, UploadBytes: credit.UploadBytes, DownloadBytes: credit.DownloadBytes})
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].UserID < out[j-1].UserID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
