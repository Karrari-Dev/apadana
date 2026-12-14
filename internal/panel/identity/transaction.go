package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *Store) AuthenticateTx(ctx context.Context, tx pgx.Tx, tokenHash [32]byte) (Admin, error) {
	if err := s.valid(ctx); err != nil {
		return Admin{}, err
	}
	if tx == nil || !validToken(tokenHash) {
		return Admin{}, ErrInvalid
	}
	if err := completedBootstrap(ctx, tx); err != nil {
		return Admin{}, dbError(ctx, err)
	}
	first, err := tokenState(ctx, tx, tokenHash)
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	c, err := scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM identity_admins WHERE id=$1 FOR SHARE`, first.adminID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Admin{}, ErrUnauthorized
	}
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}

	var current sessionState
	err = tx.QueryRow(ctx, `SELECT admin_id,security_epoch,expires_at,revoked_at FROM identity_sessions WHERE token_hash=$1 FOR SHARE`, tokenHash[:]).Scan(&current.adminID, &current.epoch, &current.expires, &current.revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admin{}, ErrUnauthorized
	}
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	if current.adminID != c.ID || current.epoch <= 0 || !validExpiry(current.expires) {
		return Admin{}, ErrStorage
	}
	now, err := dbNow(ctx, tx)
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	if current.revoked != nil || current.epoch != c.Epoch || !c.Enabled || !current.expires.After(now) {
		return Admin{}, ErrUnauthorized
	}
	if c.MFAEnabled {
		return Admin{}, ErrMFARequired
	}
	return c.Admin, nil
}
