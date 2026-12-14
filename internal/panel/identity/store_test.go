package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func identityHash(seed byte) string {
	return "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat(string([]byte{seed}), 32)))
}

func identityToken(seed byte) (token [32]byte) { token[0] = seed; return }

func identityExpected() Credential {
	return Credential{Admin: Admin{ID: 1, Username: "SyntheticAdmin", Role: "admin", Epoch: 1}, PasswordHash: identityHash(1), Enabled: true}
}

func TestIdentityInvalidInputsBeforeDatabase(t *testing.T) {
	if store, err := NewStore(nil); err != ErrInvalid || store != nil {
		t.Fatal("nil pool accepted")
	}
	s, _ := NewStore(new(pgxpool.Pool))
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"nil-store":   func() error { var absent *Store; _, err := absent.Status(ctx); return err },
		"zero-store":  func() error { var zero Store; _, err := zero.Status(ctx); return err },
		"nil-context": func() error { _, err := s.Status(nil); return err },
		"setup-username": func() error {
			_, err := s.Setup(ctx, "bad name", identityHash(1), identityToken(1), time.Now().Add(time.Hour))
			return err
		},
		"setup-hash": func() error {
			_, err := s.Setup(ctx, "SyntheticAdmin", "malformed", identityToken(1), time.Now().Add(time.Hour))
			return err
		},
		"setup-token": func() error {
			_, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), [32]byte{}, time.Now().Add(time.Hour))
			return err
		},
		"setup-expiry": func() error {
			_, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(1), time.Time{})
			return err
		},
		"lookup": func() error { _, err := s.Credential(ctx, "bad@name"); return err },
		"login-expected": func() error {
			_, err := s.Login(ctx, Credential{}, identityToken(1), time.Now().Add(time.Hour))
			return err
		},
		"authenticate": func() error { _, err := s.Authenticate(ctx, [32]byte{}); return err },
		"logout":       func() error { return s.Logout(ctx, [32]byte{}) },
		"change-current": func() error {
			_, err := s.ChangeCredential(ctx, [32]byte{}, identityExpected(), "NewAdmin", identityHash(2), identityToken(2), time.Now().Add(time.Hour))
			return err
		},
		"change-hash": func() error {
			_, err := s.ChangeCredential(ctx, identityToken(1), identityExpected(), "NewAdmin", "malformed", identityToken(2), time.Now().Add(time.Hour))
			return err
		},
		"rate-route": func() error {
			_, err := s.CheckAttempt(ctx, "unknown", netip.MustParseAddr("192.0.2.1"), "SyntheticAdmin")
			return err
		},
		"rate-client": func() error { _, err := s.CheckAttempt(ctx, "login", netip.Addr{}, "SyntheticAdmin"); return err },
		"rate-zone": func() error {
			_, err := s.CheckAttempt(ctx, "login", netip.MustParseAddr("fe80::1%eth0"), "SyntheticAdmin")
			return err
		},
		"rate-username": func() error {
			_, err := s.CheckAttempt(ctx, "login", netip.MustParseAddr("192.0.2.1"), "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err != ErrInvalid {
				t.Fatal("invalid input reached database or wrong error")
			}
		})
	}
}

func TestIdentityCancellationBeforeDatabase(t *testing.T) {
	s, _ := NewStore(new(pgxpool.Pool))
	for _, deadline := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		want := context.Canceled
		if deadline {
			cancel()
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			want = context.DeadlineExceeded
		} else {
			cancel()
		}
		for _, call := range []func() error{
			func() error { _, err := s.Status(ctx); return err },
			func() error {
				_, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(1), time.Now().Add(time.Hour))
				return err
			},
			func() error { _, err := s.Credential(ctx, "SyntheticAdmin"); return err },
			func() error {
				_, err := s.Login(ctx, identityExpected(), identityToken(1), time.Now().Add(time.Hour))
				return err
			},
			func() error { _, err := s.Authenticate(ctx, identityToken(1)); return err },
			func() error { return s.Logout(ctx, identityToken(1)) },
			func() error {
				_, err := s.ChangeCredential(ctx, identityToken(1), identityExpected(), "NewAdmin", identityHash(2), identityToken(2), time.Now().Add(time.Hour))
				return err
			},
			func() error {
				_, err := s.CheckAttempt(ctx, "login", netip.MustParseAddr("192.0.2.1"), "SyntheticAdmin")
				return err
			},
		} {
			if err := call(); !errors.Is(err, want) {
				t.Fatal("cancellation not preserved")
			}
		}
		cancel()
	}
}

func TestIdentityCredentialFormattingRedactsHash(t *testing.T) {
	credential := identityExpected()
	for _, value := range []any{credential, &credential, credential.Admin, &credential.Admin} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			text := fmt.Sprintf(format, value)
			if !strings.Contains(text, "REDACTED") || strings.Contains(text, credential.PasswordHash) {
				t.Fatal("identity formatting exposed sensitive record")
			}
		}
	}
}
