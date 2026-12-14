package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Store) MFAEnabled(ctx context.Context, adminID int64) (bool, error) {
	if err := s.valid(ctx); err != nil {
		return false, err
	}
	var enabled bool
	err := s.pool.QueryRow(ctx, `SELECT enabled FROM admin_mfa WHERE admin_id=$1`, adminID).Scan(&enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, dbError(ctx, err)
	}
	return enabled, nil
}

func (s *Store) BeginMFA(ctx context.Context, adminID int64, username string) (string, string, string, error) {
	if err := s.valid(ctx); err != nil {
		return "", "", "", err
	}
	enabled, err := s.MFAEnabled(ctx, adminID)
	if err != nil {
		return "", "", "", err
	}
	if enabled {
		return "", "", "", ErrConflict
	}
	text, _, err := newTOTPSecret()
	if err != nil {
		return "", "", "", ErrStorage
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO admin_mfa(admin_id, pending_secret) VALUES($1,$2)
		ON CONFLICT (admin_id) DO UPDATE SET pending_secret=EXCLUDED.pending_secret
		WHERE admin_mfa.enabled=false`, adminID, text)
	if err != nil {
		return "", "", "", dbError(ctx, err)
	}
	uri := provisioningURI(username, text)
	return text, uri, qrDataURL(uri), nil
}

func (s *Store) EnableMFA(ctx context.Context, adminID int64, code string, now time.Time) ([]string, error) {
	if err := s.valid(ctx); err != nil {
		return nil, err
	}
	var pending string
	var enabled bool
	err := s.pool.QueryRow(ctx, `SELECT pending_secret, enabled FROM admin_mfa WHERE admin_id=$1`, adminID).Scan(&pending, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || pending == "" {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, dbError(ctx, err)
	}
	if enabled {
		return nil, ErrConflict
	}
	raw, err := decodeTOTPSecret(pending)
	if err != nil {
		return nil, ErrInvalid
	}
	step, ok := totpMatches(raw, code, now, 0)
	if !ok {
		return nil, ErrUnauthorized
	}
	codes, hashes, err := backupCodes()
	if err != nil {
		return nil, ErrStorage
	}
	tag, err := s.pool.Exec(ctx, `UPDATE admin_mfa SET secret=pending_secret, pending_secret='', enabled=true, last_step=$2, backup_hashes=$3 WHERE admin_id=$1 AND enabled=false`, adminID, step, hashes)
	if err != nil || tag.RowsAffected() != 1 {
		return nil, ErrStorage
	}
	return codes, nil
}

func (s *Store) DisableMFA(ctx context.Context, adminID int64, code string, now time.Time) error {
	ok, err := s.useMFA(ctx, adminID, code, now)
	if err != nil || !ok {
		if err == nil {
			return ErrUnauthorized
		}
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE admin_mfa SET enabled=false, secret='', pending_secret='', last_step=0, backup_hashes='' WHERE admin_id=$1`, adminID)
	if err != nil {
		return ErrStorage
	}
	_, err = s.pool.Exec(ctx, `UPDATE identity_sessions SET revoked_at=clock_timestamp() WHERE admin_id=$1 AND revoked_at IS NULL`, adminID)
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Store) AcceptMFA(ctx context.Context, adminID int64, code string, now time.Time) error {
	enabled, err := s.MFAEnabled(ctx, adminID)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	if strings.TrimSpace(code) == "" {
		return errMFANeeded
	}
	ok, err := s.useMFA(ctx, adminID, code, now)
	if err != nil {
		return err
	}
	if !ok {
		return errMFACode
	}
	return nil
}

var (
	errMFANeeded = errors.New("two-factor code required")
	errMFACode   = errors.New("invalid two-factor code")
)

func MFANeeded(err error) bool   { return errors.Is(err, errMFANeeded) }
func MFARejected(err error) bool { return errors.Is(err, errMFACode) }

func (s *Store) useMFA(ctx context.Context, adminID int64, code string, now time.Time) (bool, error) {
	var secret string
	var last int64
	var backups string
	var enabled bool
	err := s.pool.QueryRow(ctx, `SELECT secret, last_step, backup_hashes, enabled FROM admin_mfa WHERE admin_id=$1`, adminID).Scan(&secret, &last, &backups, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || !enabled {
		return false, ErrInvalid
	}
	if err != nil {
		return false, dbError(ctx, err)
	}
	raw, err := decodeTOTPSecret(secret)
	if err != nil {
		return false, ErrStorage
	}
	if step, ok := totpMatches(raw, code, now, last); ok {
		tag, err := s.pool.Exec(ctx, `UPDATE admin_mfa SET last_step=$2 WHERE admin_id=$1 AND last_step=$3`, adminID, step, last)
		if err != nil {
			return false, ErrStorage
		}
		return tag.RowsAffected() == 1, nil
	}
	next, ok := takeBackup(backups, code)
	if !ok {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx, `UPDATE admin_mfa SET backup_hashes=$2 WHERE admin_id=$1 AND backup_hashes=$3`, adminID, next, backups)
	if err != nil {
		return false, ErrStorage
	}
	return tag.RowsAffected() == 1, nil
}
