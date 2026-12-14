package identity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"apadana.local/apadana/internal/platform/password"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid       = errors.New("invalid identity input")
	ErrStorage       = errors.New("identity storage unavailable")
	ErrNotFound      = errors.New("identity not found")
	ErrUnauthorized  = errors.New("identity unauthorized")
	ErrSetupComplete = errors.New("identity setup already completed")
	ErrConflict      = errors.New("identity conflict")
	ErrMFARequired   = errors.New("identity requires MFA")
	ErrRateLimited   = errors.New("identity attempt rate limited")
)

const maxAdminID int64 = 9007199254740991

type Admin struct {
	ID             int64
	Username, Role string
	Epoch          int64
	MFAEnabled     bool
}

type Credential struct {
	Admin
	PasswordHash string
	Enabled      bool
}

func (Admin) String() string             { return "identity.Admin{[REDACTED]}" }
func (Admin) GoString() string           { return "identity.Admin{[REDACTED]}" }
func (Admin) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "identity.Admin{[REDACTED]}") }
func (Credential) String() string        { return "identity.Credential{[REDACTED]}" }
func (Credential) GoString() string      { return "identity.Credential{[REDACTED]}" }
func (Credential) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.Credential{[REDACTED]}")
}

type Store struct{ pool *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &Store{pool: pool}, nil
}

func (s *Store) valid(ctx context.Context) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}

func dbError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	for _, sentinel := range []error{ErrInvalid, ErrStorage, ErrNotFound, ErrUnauthorized, ErrSetupComplete, ErrConflict, ErrMFARequired, ErrRateLimited} {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return ErrStorage
}

func validUsername(name string) bool {
	if len(name) < 3 || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		ch := name[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
			continue
		}
		if i > 0 && (ch == '_' || ch == '-') {
			continue
		}
		return false
	}
	return true
}

func validAdmin(a Admin) bool {
	return a.ID > 0 && a.ID <= maxAdminID && a.Epoch > 0 && validUsername(a.Username) && (a.Role == "admin" || a.Role == "reseller")
}

func validCredential(c Credential) bool {
	return validAdmin(c.Admin) && password.ValidateRecord(c.PasswordHash) == nil
}
func validToken(token [32]byte) bool { return token != ([32]byte{}) }
func validExpiry(expiry time.Time) bool {
	return !expiry.IsZero() && expiry.Year() >= 1 && expiry.Year() <= 9999
}
func normalizeExpiry(expiry time.Time) time.Time { return expiry.UTC().Truncate(time.Microsecond) }

func sameCredential(current, expected Credential) bool {
	return current.ID == expected.ID && current.Epoch == expected.Epoch && current.Username == expected.Username && current.Role == expected.Role && current.PasswordHash == expected.PasswordHash && current.Enabled == expected.Enabled && current.MFAEnabled == expected.MFAEnabled
}
