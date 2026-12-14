package install

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"apadana.local/apadana/internal/platform/password"
)

type bootstrapAdmin struct {
	Username       string   `json:"username,omitempty"`
	PasswordHash   string   `json:"password_hash,omitempty"`
	TokenHash      [32]byte `json:"session_digest,omitempty"`
	SetupTokenHash string   `json:"setup_token_hash,omitempty"`
}

func (bootstrapAdmin) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.PreparedAdministrator[redacted]")
}
func (a bootstrapAdmin) valid() bool {
	if len(a.SetupTokenHash) == 64 {
		for _, c := range a.SetupTokenHash {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		return true
	}
	return validAdmin(adminInput{Username: a.Username, Password: "SyntheticValidation24"}) && password.ValidateRecord(a.PasswordHash) == nil && a.TokenHash != ([32]byte{})
}
func (a *bootstrapAdmin) clear() {
	a.Username = ""
	a.PasswordHash = ""
	a.SetupTokenHash = ""
	clear(a.TokenHash[:])
}
func validAdmin(a adminInput) bool { _, e := parseAdmin(mustJSON(a)); return e == nil }
func prepareBootstrapAdmin(ctx context.Context, input adminInput) (bootstrapAdmin, error) {
	if e := checkContext(ctx); e != nil {
		return bootstrapAdmin{}, e
	}
	if !validAdmin(input) {
		return bootstrapAdmin{}, ErrInvalid
	}
	b := []byte(input.Password)
	defer clear(b)
	hash, e := password.Hash(ctx, b)
	if e != nil {
		if ctx.Err() != nil {
			return bootstrapAdmin{}, ctx.Err()
		}
		return bootstrapAdmin{}, ErrStorage
	}
	var token [32]byte
	if _, e = rand.Read(token[:]); e != nil {
		return bootstrapAdmin{}, ErrStorage
	}
	digest := sha256.Sum256(token[:])
	clear(token[:])
	return bootstrapAdmin{Username: input.Username, PasswordHash: hash, TokenHash: digest}, nil
}
