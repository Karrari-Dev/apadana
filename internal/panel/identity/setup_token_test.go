package identity

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/setupgate"
)

func TestIdentityPGSetupTokenOnce(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	text, hash, err := setupgate.Token()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1)`, hash[:]); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour)
	if _, err = s.ConsumeSetup(ctx, strings.Repeat("ab", 32), "SyntheticAdmin", identityHash(1), identityToken(1), expiry); err != ErrUnauthorized {
		t.Fatal("invalid token accepted")
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM panel_setup`) != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_admins`) != 0 {
		t.Fatal("invalid token changed setup")
	}
	if _, err = s.ConsumeSetup(ctx, text, "SyntheticAdmin", identityHash(1), identityToken(1), expiry); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ConsumeSetup(ctx, text, "SyntheticAdmin", identityHash(1), identityToken(2), expiry); err != ErrSetupComplete {
		t.Fatal("token reused")
	}
	if _, err = s.RotateSetup(ctx); err != ErrSetupComplete {
		t.Fatal("link rotated after an administrator exists")
	}
	if needed, err := s.Status(ctx); err != nil || needed || identityCount(t, p, ctx, `SELECT count(*) FROM panel_setup`) != 0 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_admins`) != 1 {
		t.Fatal("setup stayed open")
	}
}

func TestIdentityPGSetupTokenRace(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	text, hash, err := setupgate.Token()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1)`, hash[:]); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.ConsumeSetup(ctx, text, "SyntheticAdmin", identityHash(1), identityToken(byte(i+1)), time.Now().Add(time.Hour))
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, ErrSetupComplete) && !errors.Is(err, ErrUnauthorized) {
			t.Fatal("unexpected setup race outcome")
		}
	}
	if success != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_admins`) != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM panel_setup`) != 0 {
		t.Fatal("two setups committed")
	}
}

func TestIdentityPGSetupLinkRotates(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	text, hash, err := setupgate.Token()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO panel_setup(id, token_hash) VALUES(1,$1)`, hash[:]); err != nil {
		t.Fatal(err)
	}
	next, err := s.RotateSetup(ctx)
	if err != nil || next == "" || next == text {
		t.Fatal("setup link did not rotate")
	}
	expiry := time.Now().Add(time.Hour)
	if _, err = s.ConsumeSetup(ctx, text, "SyntheticAdmin", identityHash(1), identityToken(1), expiry); err != ErrUnauthorized {
		t.Fatal("rotated token still worked")
	}
	if _, err = s.ConsumeSetup(ctx, next, "SyntheticAdmin", identityHash(1), identityToken(1), expiry); err != nil {
		t.Fatal(err)
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_admins`) != 1 {
		t.Fatal("rotated link did not create the administrator")
	}
}
