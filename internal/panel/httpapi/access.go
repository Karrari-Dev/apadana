package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"apadana.local/apadana/internal/panel/apikey"
	"apadana.local/apadana/internal/panel/identity"
)

type caller struct {
	admin  identity.Admin
	proof  sessionProof
	keyID  int64
	scopes map[string]struct{}
}

type rememberedAdmin struct{}

var keyGate apikey.Gate

func UseAPIKeys(gate apikey.Gate) { keyGate = gate }

func (c caller) allow(scope string) bool {
	return c.keyID > 0 && apikey.Allows(c.admin.Role, c.scopes, scope)
}

func (c caller) carry(r *http.Request, scope string) *http.Request {
	if r == nil || c.keyID < 1 {
		return r
	}
	ctx := apikey.Bind(r.Context(), c.keyID, scope)
	return r.WithContext(context.WithValue(ctx, rememberedAdmin{}, c.admin))
}

func remembered(ctx context.Context) (identity.Admin, bool) {
	if ctx == nil {
		return identity.Admin{}, false
	}
	admin, ok := ctx.Value(rememberedAdmin{}).(identity.Admin)
	return admin, ok && admin.ID > 0
}

func apiKeyMaterial(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	headers := r.Header.Values("Authorization")
	if len(headers) > 1 {
		return "", false
	}
	if len(headers) == 1 {
		scheme, text, found := strings.Cut(strings.TrimSpace(headers[0]), " ")
		if !found || !strings.EqualFold(scheme, "Bearer") {
			return "", false
		}
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "apadana_") {
			return text, true
		}
		return "", false
	}
	values := r.Header.Values("X-Api-Key")
	if len(values) == 0 {
		return "", false
	}
	if len(values) != 1 {
		return "", true
	}
	return strings.TrimSpace(values[0]), true
}

func takeCaller(ctx context.Context, r *http.Request) (caller, error) {
	if text, ok := apiKeyMaterial(r); ok {
		if keyGate == nil {
			return caller{}, apikey.ErrUnauthenticated
		}
		principal, err := keyGate.Authenticate(ctx, text)
		if err != nil {
			return caller{}, err
		}
		return caller{admin: principal.Admin, keyID: principal.ID, scopes: principal.Scopes}, nil
	}
	proof, err := parseAuthToken(r)
	if err != nil {
		clear(proof.raw[:])
		return caller{}, err
	}
	return caller{proof: proof}, nil
}

func serviceProof(w http.ResponseWriter, r *http.Request, origin, scope string, mutation bool) (sessionProof, bool) {
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return sessionProof{}, false
	}
	if mutation {
		if !allowedOrigin(r, origin, access.proof.cookie) || access.proof.cookie && !validCSRF(r, access.proof.raw) {
			clear(access.proof.raw[:])
			writeError(w, 403, "origin or CSRF rejected")
			return sessionProof{}, false
		}
	} else if len(r.Header.Values("Origin")) > 0 && !allowedOrigin(r, origin, false) {
		clear(access.proof.raw[:])
		writeError(w, 403, "origin rejected")
		return sessionProof{}, false
	}
	if access.keyID != 0 && !access.allow(scope) {
		clear(access.proof.raw[:])
		writeError(w, 403, "insufficient scope")
		return sessionProof{}, false
	}
	if access.keyID != 0 {
		carried := access.carry(r, scope)
		*r = *carried
	}
	return access.proof, true
}

func rejectSessionOnlyKey(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := apiKeyMaterial(r); !ok {
		return false
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return true
	}
	if access.keyID < 1 {
		writeError(w, 401, "invalid API key")
		return true
	}
	writeError(w, 403, "admin session required")
	return true
}

func writeAuthGate(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, apikey.ErrLimited):
		w.Header().Set("Retry-After", "1")
		writeError(w, 429, "rate limit exceeded")
	case errors.Is(err, apikey.ErrExpired):
		writeError(w, 401, "expired API key")
	case errors.Is(err, apikey.ErrUnauthenticated):
		writeError(w, 401, "invalid API key")
	case errors.Is(err, apikey.ErrStorage), errors.Is(err, identity.ErrStorage):
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "authentication unavailable")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		w.Header().Set("Retry-After", "1")
		writeError(w, 503, "authentication unavailable")
	default:
		writeError(w, 401, "authentication required")
	}
}

func realtimeScope(topic string) string {
	switch topic {
	case "dashboard", "sessions", "traffic":
		return "stats.read"
	case "nodes":
		return "nodes.read"
	case "users":
		return "users.read"
	case "logs":
		return "logs.read"
	default:
		return ""
	}
}
