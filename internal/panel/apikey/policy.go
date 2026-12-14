package apikey

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxActive = 10
	RateLimit = 120
	maxName   = 64
	maxScopes = 32
)

var (
	ErrInvalid         = errors.New("invalid API key request")
	ErrUnauthenticated = errors.New("invalid API key")
	ErrExpired         = errors.New("expired API key")
	ErrLimited         = errors.New("rate limit exceeded")
	ErrScope           = errors.New("insufficient scope")
	ErrScopeGone       = errors.New("API key has no remaining grantable scopes")
	ErrCap             = errors.New("active API key limit reached")
	ErrNotFound        = errors.New("API key not found")
	ErrRevoked         = errors.New("API key already revoked")
	ErrStorage         = errors.New("API key storage unavailable")
	ErrInput           = errors.New("invalid API key input")
)

var issuable = []string{
	"logs.read",
	"nodes.read",
	"nodes.write",
	"resellers.manage",
	"settings.read",
	"settings.write",
	"stats.read",
	"users.read",
	"users.write",
}

func Issuable() []string {
	return append([]string{}, issuable...)
}

func Permissions(role string) []string {
	switch role {
	case "admin":
		return []string{"admin.full"}
	case "reseller":
		return []string{"users.read", "users.write", "stats.read", "api_keys.read", "api_keys.write"}
	default:
		return []string{}
	}
}

func RoleAllows(role, scope string) bool {
	if scope == "" {
		return false
	}
	if role == "admin" {
		return true
	}
	if role != "reseller" {
		return false
	}
	switch scope {
	case "users.read", "users.write", "stats.read", "api_keys.read", "api_keys.write":
		return true
	default:
		return false
	}
}

func Grantable(role string) []string {
	if role == "admin" {
		return Issuable()
	}
	if role == "reseller" {
		return []string{"stats.read", "users.read", "users.write"}
	}
	return []string{}
}

func grantableSet(role string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, scope := range Grantable(role) {
		out[scope] = struct{}{}
	}
	return out
}

func knownScope(scope string) bool {
	for _, item := range issuable {
		if item == scope {
			return true
		}
	}
	return false
}

type Input struct {
	Name    string
	Scopes  []string
	Expires *time.Time
	Limit   int
}

type InputError struct{ Text string }

func (e InputError) Error() string { return e.Text }

func (e InputError) Unwrap() error { return ErrInput }

func Clean(role, name string, scopes []string, days *int, now time.Time) (Input, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxName || strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return Input{}, InputError{Text: "name is required"}
	}
	seen := map[string]struct{}{}
	cleaned := make([]string, 0, len(scopes))
	for _, item := range scopes {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		cleaned = append(cleaned, item)
	}
	if len(cleaned) == 0 {
		return Input{}, InputError{Text: "at least one scope is required"}
	}
	if len(cleaned) > maxScopes {
		return Input{}, InputError{Text: "too many scopes"}
	}
	sortScopes(cleaned)
	for _, item := range cleaned {
		if !knownScope(item) {
			return Input{}, InputError{Text: "unknown or disallowed API scopes"}
		}
	}
	allowed := grantableSet(role)
	for _, item := range cleaned {
		if _, ok := allowed[item]; !ok {
			return Input{}, ErrScope
		}
	}
	var expires *time.Time
	if days != nil {
		if *days < 1 || *days > 3650 {
			return Input{}, InputError{Text: "expires_in_days is invalid"}
		}
		at := now.UTC().Add(time.Duration(*days) * 24 * time.Hour)
		expires = &at
	}
	return Input{Name: name, Scopes: cleaned, Expires: expires}, nil
}

func KeepScopes(role string, current []string) ([]string, error) {
	allowed := grantableSet(role)
	kept := make([]string, 0, len(current))
	seen := map[string]struct{}{}
	for _, item := range current {
		if _, ok := allowed[item]; !ok {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		kept = append(kept, item)
	}
	if len(kept) == 0 {
		return nil, ErrScopeGone
	}
	sortScopes(kept)
	return kept, nil
}

func Allows(role string, granted map[string]struct{}, scope string) bool {
	if scope == "" || granted == nil {
		return false
	}
	if _, ok := granted[scope]; !ok {
		return false
	}
	_, ok := grantableSet(role)[scope]
	return ok
}

func sortScopes(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}
