package apikey

import (
	"errors"
	"testing"
	"time"
)

func TestKeyMaterialAndScopes(t *testing.T) {
	secret, prefix, sum, err := newSecret()
	if err != nil || len(secret) != 51 || len(prefix) != 16 || len(sum) != 64 || secret[:16] != prefix {
		t.Fatal("secret was not a single-use panel key")
	}
	got, ok := digest(secret)
	if !ok || got != sum {
		t.Fatal("digest did not match the issued key")
	}
	if _, ok = digest(secret + "x"); ok {
		t.Fatal("altered key was accepted")
	}
	if _, ok = digest("apadana_not-a-key"); ok {
		t.Fatal("short key was accepted")
	}
	days := 30
	in, err := Clean("admin", "  bot  ", []string{"users.write", "users.read", "users.read"}, &days, time.Unix(1_700_000_000, 0).UTC())
	if err != nil || in.Name != "bot" || len(in.Scopes) != 2 || in.Scopes[0] != "users.read" || in.Scopes[1] != "users.write" || in.Expires == nil {
		t.Fatal("admin key input was not cleaned")
	}
	if _, err = Clean("reseller", "bot", []string{"settings.write"}, nil, time.Now()); !errors.Is(err, ErrScope) {
		t.Fatal("reseller granted a scope it does not hold")
	}
	if _, err = Clean("admin", "bot", []string{"api_keys.write"}, nil, time.Now()); !errors.Is(err, ErrInput) {
		t.Fatal("session-only scope was issuable")
	}
	kept, err := KeepScopes("reseller", []string{"users.read", "settings.write", "stats.read"})
	if err != nil || len(kept) != 2 || kept[0] != "stats.read" || kept[1] != "users.read" {
		t.Fatal("rotation did not keep only grantable scopes")
	}
	if _, err = KeepScopes("reseller", []string{"settings.write"}); !errors.Is(err, ErrScopeGone) {
		t.Fatal("empty rotation was accepted")
	}
	if !Allows("admin", map[string]struct{}{"users.read": {}}, "users.read") || Allows("admin", map[string]struct{}{"users.read": {}}, "users.write") || Allows("reseller", map[string]struct{}{"settings.write": {}}, "settings.write") {
		t.Fatal("scope check did not follow the key and the owner")
	}
	limit := newLimiter()
	now := time.Now()
	if !limit.allow(1, 2, now) || !limit.allow(1, 2, now) || limit.allow(1, 2, now) || !limit.allow(2, 1, now) {
		t.Fatal("per-key rate limit was not applied")
	}
	if !limit.allow(1, 2, now.Add(time.Minute+time.Millisecond)) {
		t.Fatal("rate limit did not open on the next window")
	}
}
