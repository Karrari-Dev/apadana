package identity

import (
	"context"
	"unicode"
	"unicode/utf8"

	"apadana.local/apadana/internal/platform/password"
	"github.com/jackc/pgx/v5"
)

func FreshPassword(text string) bool {
	return PasswordProblem(text) == ""
}

func PasswordProblem(text string) string {
	if !utf8.ValidString(text) {
		return "password must be valid text"
	}
	n := utf8.RuneCountInString(text)
	if n < 4 {
		return "password must be at least 4 characters"
	}
	if n > 128 {
		return "password must be at most 128 characters"
	}
	letter, digit := false, false
	for _, r := range text {
		letter = letter || unicode.IsLetter(r)
		digit = digit || unicode.IsDigit(r)
	}
	if !letter || !digit {
		return "password must include at least one letter and one number"
	}
	return ""
}

func (s *Store) ResetPrimary(ctx context.Context, username, secret string) (string, error) {
	if err := s.valid(ctx); err != nil {
		return "", err
	}
	if !FreshPassword(secret) {
		return "", ErrInvalid
	}
	if username != "" && !validUsername(username) {
		return "", ErrInvalid
	}
	hash, err := password.Hash(ctx, []byte(secret))
	if err != nil {
		return "", ErrStorage
	}
	var name string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		var current string
		err := tx.QueryRow(ctx, `SELECT id, username FROM identity_admins WHERE role='admin' ORDER BY id LIMIT 1 FOR UPDATE`).Scan(&id, &current)
		if err != nil {
			return err
		}
		next := current
		if username != "" {
			next = username
		}
		if next != current {
			var taken int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM identity_admins WHERE username=$1 AND id<>$2`, next, id).Scan(&taken); err != nil {
				return err
			}
			if taken != 0 {
				return ErrConflict
			}
		}
		if _, err = tx.Exec(ctx, `UPDATE identity_admins SET username=$2, password_hash=$3, security_epoch=security_epoch+1, mfa_enabled=false, enabled=true WHERE id=$1`, id, next, hash); err != nil {
			return err
		}
		_, _ = tx.Exec(ctx, `UPDATE admin_mfa SET enabled=false, secret='', pending_secret='', last_step=0, backup_hashes='' WHERE admin_id=$1`, id)
		if _, err = tx.Exec(ctx, `UPDATE identity_sessions SET revoked_at=clock_timestamp() WHERE admin_id=$1 AND revoked_at IS NULL`, id); err != nil {
			return err
		}
		name = next
		return nil
	})
	if err != nil {
		return "", dbError(ctx, err)
	}
	return name, nil
}

func (s *Store) ClearPrimaryMFA(ctx context.Context) error {
	if err := s.valid(ctx); err != nil {
		return err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `SELECT id FROM identity_admins WHERE role='admin' AND enabled ORDER BY id LIMIT 1 FOR UPDATE`).Scan(&id)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE identity_admins SET mfa_enabled=false, security_epoch=security_epoch+1 WHERE id=$1`, id); err != nil {
			return err
		}
		_, _ = tx.Exec(ctx, `UPDATE admin_mfa SET enabled=false, secret='', pending_secret='', last_step=0, backup_hashes='' WHERE admin_id=$1`, id)
		_, err = tx.Exec(ctx, `UPDATE identity_sessions SET revoked_at=clock_timestamp() WHERE admin_id=$1 AND revoked_at IS NULL`, id)
		return err
	})
	return dbError(ctx, err)
}
