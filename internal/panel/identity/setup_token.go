package identity

import (
	"context"
	"errors"
	"time"

	"apadana.local/apadana/internal/panel/setupgate"
	"apadana.local/apadana/internal/platform/password"
	"github.com/jackc/pgx/v5"
)

func (s *Store) ConsumeSetup(ctx context.Context, token, username, hash string, sessionHash [32]byte, expiry time.Time) (Admin, error) {
	if err := s.valid(ctx); err != nil {
		return Admin{}, err
	}
	if !validUsername(username) || password.ValidateRecord(hash) != nil || !validToken(sessionHash) || !validExpiry(expiry) {
		return Admin{}, ErrInvalid
	}
	var admin Admin
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var anchor int
		if err := tx.QueryRow(ctx, `SELECT id FROM identity_bootstrap WHERE id=1 FOR UPDATE`).Scan(&anchor); err != nil {
			return err
		}
		needed, err := bootstrap(tx.QueryRow(ctx, bootstrapSelect))
		if err != nil {
			return err
		}
		if !needed {
			return ErrSetupComplete
		}
		var stored []byte
		err = tx.QueryRow(ctx, `SELECT token_hash FROM panel_setup WHERE id=1 FOR UPDATE`).Scan(&stored)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !setupgate.Accept(stored, token) {
			return ErrUnauthorized
		}
		tag, err := tx.Exec(ctx, `DELETE FROM panel_setup WHERE id=1`)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrUnauthorized
		}
		credential, err := scanCredential(tx.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES($1,$2,'admin',1,true,false) RETURNING `+credentialColumns, username, hash))
		if err != nil {
			return err
		}
		admin = credential.Admin
		if _, err = tx.Exec(ctx, `UPDATE identity_bootstrap SET initial_admin_id=$1,completed_at=clock_timestamp() WHERE id=1`, admin.ID); err != nil {
			return err
		}
		if err = session(ctx, tx, admin, sessionHash, expiry); err != nil {
			return err
		}
		return audit(ctx, tx, admin.ID, "setup")
	})
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	return admin, nil
}

func (s *Store) RotateSetup(ctx context.Context) (string, error) {
	if err := s.valid(ctx); err != nil {
		return "", err
	}
	text, hash, err := setupgate.Token()
	if err != nil {
		return "", ErrStorage
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var anchor int
		if err := tx.QueryRow(ctx, `SELECT id FROM identity_bootstrap WHERE id=1 FOR UPDATE`).Scan(&anchor); err != nil {
			return err
		}
		needed, err := bootstrap(tx.QueryRow(ctx, bootstrapSelect))
		if err != nil {
			return err
		}
		if !needed {
			return ErrSetupComplete
		}
		_, err = tx.Exec(ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1) ON CONFLICT (id) DO UPDATE SET token_hash=EXCLUDED.token_hash`, hash[:])
		return err
	})
	if err != nil {
		return "", dbError(ctx, err)
	}
	return text, nil
}
