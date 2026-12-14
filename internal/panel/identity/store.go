package identity

import (
	"context"
	"errors"
	"math"
	"time"

	"apadana.local/apadana/internal/platform/password"
	"github.com/jackc/pgx/v5"
)

const credentialColumns = `id,username,role,security_epoch,mfa_enabled,password_hash,enabled`

func scanCredential(row pgx.Row) (Credential, error) {
	var c Credential
	if err := row.Scan(&c.ID, &c.Username, &c.Role, &c.Epoch, &c.MFAEnabled, &c.PasswordHash, &c.Enabled); err != nil {
		return Credential{}, err
	}
	if !validCredential(c) {
		return Credential{}, ErrStorage
	}
	return c, nil
}

func bootstrap(row pgx.Row) (bool, error) {
	var initial *int64
	var completed *time.Time
	var hasAdmins bool
	var exists bool
	if err := row.Scan(&initial, &completed, &hasAdmins, &exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrStorage
		}
		return false, err
	}
	if initial == nil && completed == nil && !hasAdmins {
		return true, nil
	}
	if initial != nil && *initial > 0 && *initial <= maxAdminID && completed != nil && hasAdmins && exists {
		return false, nil
	}
	return false, ErrStorage
}

const bootstrapSelect = `SELECT b.initial_admin_id,b.completed_at,EXISTS(SELECT 1 FROM identity_admins),EXISTS(SELECT 1 FROM identity_admins a WHERE a.id=b.initial_admin_id) FROM identity_bootstrap b WHERE b.id=1`

type rowQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func completedBootstrap(ctx context.Context, q rowQueryer) error {
	needed, err := bootstrap(q.QueryRow(ctx, bootstrapSelect))
	if err != nil {
		return err
	}
	if needed {
		return ErrUnauthorized
	}
	return nil
}

func (s *Store) Status(ctx context.Context) (bool, error) {
	if err := s.valid(ctx); err != nil {
		return false, err
	}
	needed, err := bootstrap(s.pool.QueryRow(ctx, bootstrapSelect))
	return needed, dbError(ctx, err)
}

func dbNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

func audit(ctx context.Context, tx pgx.Tx, id int64, action string) error {
	_, err := tx.Exec(ctx, `INSERT INTO identity_audit(admin_id,action) VALUES($1,$2)`, id, action)
	return err
}

func session(ctx context.Context, tx pgx.Tx, admin Admin, token [32]byte, expiry time.Time) error {
	now, err := dbNow(ctx, tx)
	if err != nil {
		return err
	}
	expiry = normalizeExpiry(expiry)
	if !expiry.After(now) || expiry.After(now.Add(12*time.Hour)) {
		return ErrInvalid
	}
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_sessions WHERE token_hash=$1)`, token[:]).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrConflict
	}
	if _, err = tx.Exec(ctx, `DELETE FROM identity_sessions WHERE admin_id=$1 AND (revoked_at IS NOT NULL OR expires_at <= $2 OR security_epoch <> $3)`, admin.ID, now, admin.Epoch); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM identity_sessions WHERE token_hash IN (SELECT token_hash FROM identity_sessions WHERE admin_id=$1 ORDER BY created_at DESC,token_hash DESC OFFSET 15)`, admin.ID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO identity_sessions(token_hash,admin_id,security_epoch,created_at,expires_at) VALUES($1,$2,$3,$4,$5)`, token[:], admin.ID, admin.Epoch, now, expiry)
	return err
}

func (s *Store) Setup(ctx context.Context, username, hash string, tokenHash [32]byte, expiry time.Time) (Admin, error) {
	if err := s.valid(ctx); err != nil {
		return Admin{}, err
	}
	if !validUsername(username) || password.ValidateRecord(hash) != nil || !validToken(tokenHash) || !validExpiry(expiry) {
		return Admin{}, ErrInvalid
	}
	var admin Admin
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var anchor int
		if err := tx.QueryRow(ctx, `SELECT id FROM identity_bootstrap WHERE id=1 FOR UPDATE`).Scan(&anchor); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrStorage
			}
			return err
		}
		needed, err := bootstrap(tx.QueryRow(ctx, bootstrapSelect))
		if err != nil {
			return err
		}
		if !needed {
			return ErrSetupComplete
		}
		credential, err := scanCredential(tx.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES($1,$2,'admin',1,true,false) RETURNING `+credentialColumns, username, hash))
		if err != nil {
			return err
		}
		admin = credential.Admin
		if _, err = tx.Exec(ctx, `UPDATE identity_bootstrap SET initial_admin_id=$1,completed_at=clock_timestamp() WHERE id=1`, admin.ID); err != nil {
			return err
		}
		if err = session(ctx, tx, admin, tokenHash, expiry); err != nil {
			return err
		}
		return audit(ctx, tx, admin.ID, "setup")
	})
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	return admin, nil
}

func (s *Store) Credential(ctx context.Context, username string) (Credential, error) {
	if err := s.valid(ctx); err != nil {
		return Credential{}, err
	}
	if !validUsername(username) {
		return Credential{}, ErrInvalid
	}
	if err := completedBootstrap(ctx, s.pool); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return Credential{}, ErrNotFound
		}
		return Credential{}, dbError(ctx, err)
	}
	c, err := scanCredential(s.pool.QueryRow(ctx, `SELECT `+credentialColumns+` FROM identity_admins WHERE username=$1`, username))
	if errors.Is(err, pgx.ErrNoRows) {
		return Credential{}, ErrNotFound
	}
	if err != nil {
		return Credential{}, dbError(ctx, err)
	}
	return c, nil
}

func (s *Store) Login(ctx context.Context, expected Credential, tokenHash [32]byte, expiry time.Time) (Admin, error) {
	if err := s.valid(ctx); err != nil {
		return Admin{}, err
	}
	if !validCredential(expected) || !validToken(tokenHash) || !validExpiry(expiry) {
		return Admin{}, ErrInvalid
	}
	var admin Admin
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := completedBootstrap(ctx, tx); err != nil {
			return err
		}
		current, err := scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM identity_admins WHERE id=$1 FOR UPDATE`, expected.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if !current.Enabled {
			return ErrUnauthorized
		}
		if current.MFAEnabled {
			return ErrMFARequired
		}
		if !sameCredential(current, expected) {
			return ErrUnauthorized
		}
		admin = current.Admin
		if err = session(ctx, tx, admin, tokenHash, expiry); err != nil {
			return err
		}
		return audit(ctx, tx, admin.ID, "login")
	})
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	return admin, nil
}

func (s *Store) Authenticate(ctx context.Context, tokenHash [32]byte) (Admin, error) {
	if err := s.valid(ctx); err != nil {
		return Admin{}, err
	}
	if !validToken(tokenHash) {
		return Admin{}, ErrInvalid
	}
	if err := completedBootstrap(ctx, s.pool); err != nil {
		return Admin{}, dbError(ctx, err)
	}

	c, err := scanCredential(s.pool.QueryRow(ctx, `SELECT a.id,a.username,a.role,a.security_epoch,a.mfa_enabled,a.password_hash,a.enabled FROM identity_sessions s JOIN identity_admins a ON a.id=s.admin_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND s.security_epoch=a.security_epoch AND a.enabled`, tokenHash[:]))
	if errors.Is(err, pgx.ErrNoRows) {
		return Admin{}, ErrUnauthorized
	}
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	if c.MFAEnabled {
		return Admin{}, ErrMFARequired
	}
	return c.Admin, nil
}

type sessionState struct {
	adminID, epoch int64
	expires        time.Time
	revoked        *time.Time
}

func tokenState(ctx context.Context, tx pgx.Tx, token [32]byte) (sessionState, error) {
	var state sessionState
	err := tx.QueryRow(ctx, `SELECT admin_id,security_epoch,expires_at,revoked_at FROM identity_sessions WHERE token_hash=$1`, token[:]).Scan(&state.adminID, &state.epoch, &state.expires, &state.revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return sessionState{}, ErrUnauthorized
	}
	if err == nil && (state.adminID <= 0 || state.adminID > maxAdminID || state.epoch <= 0 || !validExpiry(state.expires)) {
		return sessionState{}, ErrStorage
	}
	return state, err
}

func (s *Store) Logout(ctx context.Context, tokenHash [32]byte) error {
	if err := s.valid(ctx); err != nil {
		return err
	}
	if !validToken(tokenHash) {
		return ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := completedBootstrap(ctx, tx); err != nil {
			return err
		}
		state, err := tokenState(ctx, tx, tokenHash)
		if err != nil {
			return err
		}
		c, err := scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM identity_admins WHERE id=$1 FOR UPDATE`, state.adminID))
		if err != nil {
			return err
		}
		state, err = tokenState(ctx, tx, tokenHash)
		if err != nil {
			return err
		}
		if state.adminID != c.ID {
			return ErrStorage
		}
		if state.revoked != nil {
			return nil
		}
		now, err := dbNow(ctx, tx)
		if err != nil {
			return err
		}
		if !c.Enabled || state.epoch != c.Epoch || !state.expires.After(now) {
			return ErrUnauthorized
		}
		if _, err = tx.Exec(ctx, `UPDATE identity_sessions SET revoked_at=$1 WHERE token_hash=$2 AND revoked_at IS NULL`, now, tokenHash[:]); err != nil {
			return err
		}
		return audit(ctx, tx, c.ID, "logout")
	})
	return dbError(ctx, err)
}

func (s *Store) ChangeCredential(ctx context.Context, currentToken [32]byte, expected Credential, newUsername, newHash string, newToken [32]byte, expiry time.Time) (Admin, error) {
	if err := s.valid(ctx); err != nil {
		return Admin{}, err
	}
	if !validToken(currentToken) || !validCredential(expected) || !validUsername(newUsername) || password.ValidateRecord(newHash) != nil || !validToken(newToken) || !validExpiry(expiry) {
		return Admin{}, ErrInvalid
	}
	if currentToken == newToken {
		return Admin{}, ErrConflict
	}
	var admin Admin
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := completedBootstrap(ctx, tx); err != nil {
			return err
		}
		state, err := tokenState(ctx, tx, currentToken)
		if err != nil {
			return err
		}
		if state.adminID != expected.ID {
			return ErrUnauthorized
		}
		current, err := scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM identity_admins WHERE id=$1 FOR UPDATE`, state.adminID))
		if err != nil {
			return err
		}
		state, err = tokenState(ctx, tx, currentToken)
		if err != nil {
			return err
		}
		if state.adminID != current.ID {
			return ErrStorage
		}
		now, err := dbNow(ctx, tx)
		if err != nil {
			return err
		}
		if !current.Enabled || state.revoked != nil || state.epoch != current.Epoch || !state.expires.After(now) {
			return ErrUnauthorized
		}
		if current.MFAEnabled {
			return ErrMFARequired
		}
		if !sameCredential(current, expected) || current.Epoch == math.MaxInt64 {
			return ErrConflict
		}
		changed, err := scanCredential(tx.QueryRow(ctx, `UPDATE identity_admins SET username=$1,password_hash=$2,security_epoch=security_epoch+1 WHERE id=$3 AND security_epoch=$4 RETURNING `+credentialColumns, newUsername, newHash, current.ID, current.Epoch))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		admin = changed.Admin
		if err = session(ctx, tx, admin, newToken, expiry); err != nil {
			return err
		}
		return audit(ctx, tx, admin.ID, "credentials_changed")
	})
	if err != nil {
		return Admin{}, dbError(ctx, err)
	}
	return admin, nil
}
