package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/db/migrations"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func identityDatabase(t *testing.T) (*Store, *pgxpool.Pool, context.Context) {
	t.Helper()
	return identityDatabaseBefore(t, "")
}

func identityDatabaseBefore(t *testing.T, before string) (*Store, *pgxpool.Pool, context.Context) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file not configured; NOT_RUN")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private PostgreSQL DSN path")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 4096 {
		t.Fatal("invalid private PostgreSQL DSN file")
	}
	if runtime.GOOS == "linux" && info.Mode().Perm() != 0600 {
		t.Fatal("private PostgreSQL DSN file permissions invalid")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("cannot read private PostgreSQL DSN file")
	}
	defer clear(data)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(data)))
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("fixture database is not an isolated test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cfg.MaxConns = 8
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		cancel()
		t.Fatal("cannot open isolated test database")
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot name private test schema")
	}
	schema := "identity_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		control.Close()
		cancel()
		t.Fatal("cannot create private test schema")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`)
		done()
		control.Close()
		cancel()
		t.Fatal("cannot open private schema pool")
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()

		if !regexp.MustCompile(`^identity_test_[0-9a-f]{32}$`).MatchString(schema) {
			t.Error("refused unknown schema cleanup")
		} else if _, err := control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`); err != nil {
			t.Error("private schema cleanup failed")
		}
		control.Close()
		cancel()
	})
	if before == "" {
		if err := postgres.Migrate(ctx, pool); err != nil {
			t.Fatal("isolated schema migration failed")
		}
	} else {
		identityOldSchema(t, pool, ctx, before)
	}
	store, err := NewStore(pool)
	if err != nil {
		t.Fatal("cannot construct identity store")
	}
	return store, pool, ctx
}

func identityOldSchema(t *testing.T, pool *pgxpool.Pool, ctx context.Context, before string) {
	t.Helper()
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		t.Fatal("cannot enumerate immutable migration fixture")
	}
	sort.Strings(names)
	found := false
	for _, name := range names {
		if name == before {
			found = true
		}
	}
	if !found {
		t.Fatal("unknown previous migration fixture boundary")
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(name text PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		t.Fatal("cannot initialize previous migration provenance")
	}
	for _, name := range names {
		if name >= before {
			break
		}
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			t.Fatal("cannot read immutable migration fixture")
		}
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)`, name, fmt.Sprintf("%x", sha256.Sum256(body)))
			return err
		}); err != nil {
			t.Fatal("cannot establish previous migration fixture")
		}
	}
}

func identitySetup(t *testing.T, s *Store, ctx context.Context) Credential {
	t.Helper()
	admin, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(1), time.Now().Add(time.Hour))
	if err != nil || admin.ID < 1 || admin.Role != "admin" || admin.Epoch != 1 || admin.MFAEnabled {
		t.Fatal("synthetic identity setup failed")
	}
	c, err := s.Credential(ctx, "SyntheticAdmin")
	if err != nil {
		t.Fatal("cannot read synthetic setup credential")
	}
	return c
}

func identityCount(t *testing.T, p *pgxpool.Pool, ctx context.Context, query string, args ...any) int {
	t.Helper()
	var count int
	if err := p.QueryRow(ctx, query, args...).Scan(&count); err != nil {
		t.Fatal("cannot inspect private fixture count")
	}
	return count
}

func TestIdentityPGSetupStatusAndRace(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	if needed, err := s.Status(ctx); err != nil || !needed {
		t.Fatal("empty fixture is not setup-required")
	}
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(byte(i+1)), time.Now().Add(time.Hour))
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	success, complete := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrSetupComplete) {
			complete++
		} else {
			t.Fatal("unexpected setup race outcome")
		}
	}
	if success != 1 || complete != 15 {
		t.Fatal("setup race did not have exactly one winner")
	}
	if needed, err := s.Status(ctx); err != nil || needed {
		t.Fatal("committed setup marker missing")
	}
	for _, query := range []string{`SELECT count(*) FROM identity_admins`, `SELECT count(*) FROM identity_sessions`, `SELECT count(*) FROM identity_audit WHERE action='setup'`} {
		if identityCount(t, p, ctx, query) != 1 {
			t.Fatal("setup was not atomic or unique")
		}
	}
}

func TestIdentityPGBootstrapCorruptionFailsClosed(t *testing.T) {
	for _, kind := range []string{"missing-anchor", "orphan-admin", "completed-missing-anchor"} {
		t.Run(kind, func(t *testing.T) {
			s, p, ctx := identityDatabase(t)
			if kind == "completed-missing-anchor" {
				identitySetup(t, s, ctx)
			}
			if kind == "orphan-admin" {
				if _, err := p.Exec(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('OrphanAdmin',$1,'admin',1,true,false)`, identityHash(1)); err != nil {
					t.Fatal("cannot create corruption fixture")
				}
			} else if _, err := p.Exec(ctx, `DELETE FROM identity_bootstrap`); err != nil {
				t.Fatal("cannot remove private fixture anchor")
			}
			if needed, err := s.Status(ctx); err != ErrStorage || needed {
				t.Fatal("corruption became fresh setup")
			}
			if _, err := s.Setup(ctx, "AnotherAdmin", identityHash(1), identityToken(2), time.Now().Add(time.Hour)); err != ErrStorage {
				t.Fatal("corruption allowed setup")
			}
			if _, err := s.Credential(ctx, "SyntheticAdmin"); err != ErrStorage {
				t.Fatal("credential lookup ignored bootstrap corruption")
			}
			if _, err := s.Authenticate(ctx, identityToken(1)); err != ErrStorage {
				t.Fatal("authentication ignored bootstrap corruption")
			}
		})
	}
}

func TestIdentityPGCredentialLookupAndLoginCAS(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	original := identitySetup(t, s, ctx)
	lookup, err := s.Credential(ctx, "SyntheticAdmin")
	if err != nil || lookup.Username != original.Username || lookup.ID != original.ID {
		t.Fatal("exact lookup changed display identity")
	}
	for _, other := range []string{"SYNTHETICADMIN", "syntheticadmin", "Syntheticadmin"} {
		if c, err := s.Credential(ctx, other); err != ErrNotFound || c != (Credential{}) {
			t.Fatal("a username in another case matched")
		}
	}
	if c, err := s.Credential(ctx, "UnknownAdmin"); err != ErrNotFound || c != (Credential{}) {
		t.Fatal("unknown credential leaked a record")
	}
	for name, mutate := range map[string]func(*Credential){
		"id": func(c *Credential) { c.ID++ }, "epoch": func(c *Credential) { c.Epoch++ }, "hash": func(c *Credential) { c.PasswordHash = identityHash(2) },
		"username": func(c *Credential) { c.Username = "SYNTHETICADMIN" }, "role": func(c *Credential) { c.Role = "reseller" }, "enabled": func(c *Credential) { c.Enabled = false }, "mfa": func(c *Credential) { c.MFAEnabled = true },
	} {
		t.Run(name, func(t *testing.T) {
			stale := original
			mutate(&stale)
			if _, err := s.Login(ctx, stale, identityToken(2), time.Now().Add(time.Hour)); err != ErrUnauthorized {
				t.Fatal("stale or caller-modified credential accepted")
			}
		})
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_sessions`) != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_audit WHERE action='login'`) != 0 {
		t.Fatal("rejected CAS created session or audit success")
	}
	if _, err := s.Login(ctx, original, identityToken(2), time.Now().Add(time.Hour)); err != nil {
		t.Fatal("matching credential snapshot rejected")
	}
	if _, err := s.Login(ctx, original, identityToken(2), time.Now().Add(time.Hour)); err != ErrConflict {
		t.Fatal("session hash collision accepted")
	}
}

func TestIdentityPGLogoutIsDurableAndIdempotent(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	identitySetup(t, s, ctx)
	if _, err := s.Authenticate(ctx, identityToken(1)); err != nil {
		t.Fatal("setup session not valid")
	}
	if err := s.Logout(ctx, identityToken(1)); err != nil {
		t.Fatal("logout failed")
	}
	if err := s.Logout(ctx, identityToken(1)); err != nil {
		t.Fatal("logout replay failed")
	}
	if _, err := s.Authenticate(ctx, identityToken(1)); err != ErrUnauthorized {
		t.Fatal("revoked session remained valid")
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_audit WHERE action='logout'`) != 1 {
		t.Fatal("logout replay produced another audit")
	}
	if _, err := s.Authenticate(ctx, identityToken(99)); err != ErrUnauthorized {
		t.Fatal("unknown token accepted")
	}
}

func TestIdentityPGCurrentRoleDisabledMFAAndExpiry(t *testing.T) {
	for _, kind := range []string{"role", "disabled", "mfa", "expired", "epoch"} {
		t.Run(kind, func(t *testing.T) {
			s, p, ctx := identityDatabase(t)
			c := identitySetup(t, s, ctx)
			var query string
			switch kind {
			case "role":
				query = `UPDATE identity_admins SET role='reseller'`
			case "disabled":
				query = `UPDATE identity_admins SET enabled=false`
			case "mfa":
				query = `UPDATE identity_admins SET mfa_enabled=true`
			case "epoch":
				query = `UPDATE identity_admins SET security_epoch=security_epoch+1`
			case "expired":
				query = `UPDATE identity_sessions SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour'`
			}
			if _, err := p.Exec(ctx, query); err != nil {
				t.Fatal("cannot change synthetic identity state")
			}
			a, err := s.Authenticate(ctx, identityToken(1))
			switch kind {
			case "role":
				if err != nil || a.Role != "reseller" {
					t.Fatal("token role overrode current database role")
				}
			case "mfa":
				if err != ErrMFARequired {
					t.Fatal("MFA was implicitly accepted")
				}
			default:
				if err != ErrUnauthorized {
					t.Fatal("inactive session accepted")
				}
			}
			if kind == "mfa" {
				if _, err := s.Login(ctx, c, identityToken(2), time.Now().Add(time.Hour)); err != ErrMFARequired {
					t.Fatal("login bypassed enabled MFA")
				}
			}
		})
	}
}

func TestIdentityPGExpiryValidationRollsBackSetup(t *testing.T) {
	for _, expiry := range []time.Time{time.Now().Add(-time.Hour), time.Now().Add(13 * time.Hour)} {
		s, p, ctx := identityDatabase(t)
		if _, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(1), expiry); err != ErrInvalid {
			t.Fatal("invalid database-relative expiry accepted")
		}
		if needed, err := s.Status(ctx); err != nil || !needed || identityCount(t, p, ctx, `SELECT count(*) FROM identity_admins`) != 0 {
			t.Fatal("invalid expiry partially committed setup")
		}
	}
}

func TestIdentityPGSessionCapAndOldestCollision(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	c := identitySetup(t, s, ctx)
	for i := 2; i <= 20; i++ {
		if _, err := s.Login(ctx, c, identityToken(byte(i)), time.Now().Add(time.Hour)); err != nil {
			t.Fatal("cannot populate bounded session fixture")
		}
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_sessions`) != 16 {
		t.Fatal("session cardinality is not capped")
	}
	if _, err := s.Authenticate(ctx, identityToken(1)); err != ErrUnauthorized {
		t.Fatal("oldest session was not pruned")
	}
	if _, err := s.Authenticate(ctx, identityToken(20)); err != nil {
		t.Fatal("newest session was pruned")
	}
	var raw []byte
	if err := p.QueryRow(ctx, `SELECT token_hash FROM identity_sessions ORDER BY created_at,token_hash LIMIT 1`).Scan(&raw); err != nil || len(raw) != 32 {
		t.Fatal("cannot inspect oldest synthetic hash")
	}
	var oldest [32]byte
	copy(oldest[:], raw)
	clear(raw)
	if _, err := s.Login(ctx, c, oldest, time.Now().Add(time.Hour)); err != ErrConflict {
		t.Fatal("prune hid an existing token hash collision")
	}
	if _, err := s.Authenticate(ctx, oldest); err != nil {
		t.Fatal("conflict damaged previous session")
	}
}

func TestIdentityPGChangeCredentialCASAndEpoch(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	c := identitySetup(t, s, ctx)
	if _, err := s.ChangeCredential(ctx, identityToken(1), c, "NewAdmin", identityHash(2), identityToken(1), time.Now().Add(time.Hour)); err != ErrConflict {
		t.Fatal("credential change reused old bearer hash")
	}
	a, err := s.ChangeCredential(ctx, identityToken(1), c, "NewAdmin", identityHash(2), identityToken(2), time.Now().Add(time.Hour))
	if err != nil || a.Epoch != 2 || a.Username != "NewAdmin" {
		t.Fatal("credential replacement failed")
	}
	if _, err := s.Authenticate(ctx, identityToken(1)); err != ErrUnauthorized {
		t.Fatal("old credential epoch remained valid")
	}
	if _, err := s.Authenticate(ctx, identityToken(2)); err != nil {
		t.Fatal("replacement session invalid")
	}
	if _, err := s.Login(ctx, c, identityToken(3), time.Now().Add(time.Hour)); err != ErrUnauthorized {
		t.Fatal("old verified snapshot remained usable")
	}
	if _, err := s.ChangeCredential(ctx, identityToken(2), c, "AnotherAdmin", identityHash(3), identityToken(3), time.Now().Add(time.Hour)); err != ErrConflict {
		t.Fatal("stale change CAS accepted")
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_audit WHERE action='credentials_changed'`) != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_sessions`) != 1 {
		t.Fatal("change was not atomic or left unbounded old sessions")
	}
}

func TestIdentityPGChangeCollisionRollsBack(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	c := identitySetup(t, s, ctx)
	if _, err := p.Exec(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('OtherAdmin',$1,'admin',1,true,false)`, identityHash(2)); err != nil {
		t.Fatal("cannot create second private fixture identity")
	}
	if _, err := s.ChangeCredential(ctx, identityToken(1), c, "OtherAdmin", identityHash(3), identityToken(2), time.Now().Add(time.Hour)); err != ErrConflict {
		t.Fatal("exact collision accepted")
	}
	if a, err := s.Authenticate(ctx, identityToken(1)); err != nil || a.Epoch != 1 || a.Username != c.Username {
		t.Fatal("collision partially changed identity")
	}
}

func TestIdentityPGConcurrentCredentialChangeSingleWinner(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	c := identitySetup(t, s, ctx)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.ChangeCredential(ctx, identityToken(1), c, fmt.Sprintf("NewAdmin%d", i), identityHash(2), identityToken(byte(i+2)), time.Now().Add(time.Hour))
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if err != ErrUnauthorized && err != ErrConflict {
			t.Fatal("unexpected credential change race outcome")
		}
	}
	if success != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_sessions`) != 1 || identityCount(t, p, ctx, `SELECT count(*) FROM identity_audit WHERE action='credentials_changed'`) != 1 {
		t.Fatal("credential CAS race admitted multiple winners")
	}
	if _, err := s.Authenticate(ctx, identityToken(1)); err != ErrUnauthorized {
		t.Fatal("concurrent credential change retained old session")
	}
}

func TestIdentityPGEpochOverflowDeniedWithoutMutation(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	identitySetup(t, s, ctx)
	if _, err := p.Exec(ctx, `UPDATE identity_admins SET security_epoch=9223372036854775807; UPDATE identity_sessions SET security_epoch=9223372036854775807`); err != nil {
		t.Fatal("cannot install private epoch boundary")
	}
	c, err := s.Credential(ctx, "SyntheticAdmin")
	if err != nil {
		t.Fatal("cannot read epoch boundary")
	}
	if _, err := s.ChangeCredential(ctx, identityToken(1), c, "NewAdmin", identityHash(2), identityToken(2), time.Now().Add(time.Hour)); err != ErrConflict {
		t.Fatal("epoch overflow accepted")
	}
	if _, err := s.Authenticate(ctx, identityToken(1)); err != nil {
		t.Fatal("overflow failure partially revoked existing session")
	}
}

func TestIdentityPGAuditFailureRollsBackMutations(t *testing.T) {
	for _, action := range []string{"setup", "login", "logout", "change"} {
		t.Run(action, func(t *testing.T) {
			s, p, ctx := identityDatabase(t)
			var c Credential
			if action != "setup" {
				c = identitySetup(t, s, ctx)
			}
			if _, err := p.Exec(ctx, `CREATE FUNCTION identity_test_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic-sensitive-marker'; END $$; CREATE TRIGGER identity_test_audit_fail BEFORE INSERT ON identity_audit FOR EACH ROW EXECUTE FUNCTION identity_test_audit_fail()`); err != nil {
				t.Fatal("cannot install private audit fault")
			}
			var err error
			switch action {
			case "setup":
				_, err = s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(1), time.Now().Add(time.Hour))
			case "login":
				_, err = s.Login(ctx, c, identityToken(2), time.Now().Add(time.Hour))
			case "logout":
				err = s.Logout(ctx, identityToken(1))
			case "change":
				_, err = s.ChangeCredential(ctx, identityToken(1), c, "NewAdmin", identityHash(2), identityToken(2), time.Now().Add(time.Hour))
			}
			if err != ErrStorage {
				t.Fatal("audit fault escaped raw or did not fail mutation")
			}
			if action == "setup" {
				if needed, err := s.Status(ctx); err != nil || !needed || identityCount(t, p, ctx, `SELECT count(*) FROM identity_admins`) != 0 {
					t.Fatal("setup survived audit failure")
				}
			} else if a, err := s.Authenticate(ctx, identityToken(1)); err != nil || a.Epoch != 1 || a.Username != c.Username {
				t.Fatal("audit fault left partial identity mutation")
			}
			if action == "login" {
				if _, err := s.Authenticate(ctx, identityToken(2)); err != ErrUnauthorized {
					t.Fatal("failed login left a session")
				}
			}
		})
	}
}

func TestIdentityPGDeferredCommitFailureIsNotSuccess(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	if _, err := p.Exec(ctx, `CREATE TABLE identity_test_guard(id bigint PRIMARY KEY); CREATE TABLE identity_test_deferred(id bigint REFERENCES identity_test_guard(id) DEFERRABLE INITIALLY DEFERRED); CREATE FUNCTION identity_test_commit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO identity_test_deferred(id) VALUES(1); RETURN NEW; END $$; CREATE TRIGGER identity_test_commit_fail AFTER INSERT ON identity_audit FOR EACH ROW EXECUTE FUNCTION identity_test_commit_fail()`); err != nil {
		t.Fatal("cannot install deferred private fault")
	}
	if a, err := s.Setup(ctx, "SyntheticAdmin", identityHash(1), identityToken(1), time.Now().Add(time.Hour)); err != ErrStorage || a != (Admin{}) {
		t.Fatal("unknown or failed commit reported success")
	}
	if needed, err := s.Status(ctx); err != nil || !needed {
		t.Fatal("failed commit left setup claim")
	}
	for _, q := range []string{`SELECT count(*) FROM identity_admins`, `SELECT count(*) FROM identity_sessions`, `SELECT count(*) FROM identity_audit`} {
		if identityCount(t, p, ctx, q) != 0 {
			t.Fatal("deferred failure left partial state")
		}
	}
}

func TestIdentityPGOnlyFailuresCountAndSuccessClears(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	client := netip.MustParseAddr("192.0.2.1")
	for range 20 {
		if wait, err := s.CheckAttempt(ctx, "login", client, "SyntheticAdmin"); err != nil || wait != 0 {
			t.Fatal("checks without failures were limited")
		}
	}
	for range 4 {
		if err := s.RecordFailure(ctx, "login", client, "SyntheticAdmin"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CheckAttempt(ctx, "login", client, "SyntheticAdmin"); err != nil {
		t.Fatal("four failures locked the pair")
	}
	if err := s.ClearFailures(ctx, "login", client, "SyntheticAdmin"); err != nil {
		t.Fatal(err)
	}
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_login_failures`) != 0 {
		t.Fatal("success did not clear the failures")
	}
	for range 4 {
		_ = s.RecordFailure(ctx, "login", client, "SyntheticAdmin")
	}
	if _, err := s.CheckAttempt(ctx, "login", client, "SyntheticAdmin"); err != nil {
		t.Fatal("failures before a success still counted")
	}
	_ = s.RecordFailure(ctx, "login", client, "SyntheticAdmin")
	wait, err := s.CheckAttempt(ctx, "login", client, "SyntheticAdmin")
	if err != ErrRateLimited || wait < 14*time.Minute || wait > 15*time.Minute {
		t.Fatal("five failures did not lock the pair for 15 minutes", wait, err)
	}
	if _, err = s.CheckAttempt(ctx, "login", netip.MustParseAddr("192.0.2.2"), "SyntheticAdmin"); err != nil {
		t.Fatal("another address was locked by the pair")
	}
	if _, err = s.CheckAttempt(ctx, "login", client, "OtherAdmin"); err != nil {
		t.Fatal("another account was locked by the pair")
	}
	if _, err = s.CheckAttempt(ctx, "credentials", client, "SyntheticAdmin"); err != nil {
		t.Fatal("routes share failures")
	}
}

func TestIdentityPGAccountLockAcrossAddresses(t *testing.T) {
	s, _, ctx := identityDatabase(t)
	for i := range 20 {
		client := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		if _, err := s.CheckAttempt(ctx, "login", client, "SyntheticAdmin"); err != nil {
			t.Fatal("account locked before 20 failures", i)
		}
		if err := s.RecordFailure(ctx, "login", client, "SyntheticAdmin"); err != nil {
			t.Fatal(err)
		}
	}
	wait, err := s.CheckAttempt(ctx, "login", netip.MustParseAddr("198.51.100.9"), "SyntheticAdmin")
	if err != ErrRateLimited || wait < 29*time.Minute || wait > 30*time.Minute {
		t.Fatal("twenty failures from many addresses did not lock the account for 30 minutes", wait, err)
	}
}

func TestIdentityPGSetupFailuresLockTheAddress(t *testing.T) {
	s, _, ctx := identityDatabase(t)
	client := netip.MustParseAddr("192.0.2.1")
	for i := range 3 {
		if _, err := s.CheckAttempt(ctx, "setup", client, "Admin"+fmt.Sprint(i)+"xx"); err != nil {
			t.Fatal("setup locked early")
		}
		_ = s.RecordFailure(ctx, "setup", client, "Admin"+fmt.Sprint(i)+"xx")
	}
	wait, err := s.CheckAttempt(ctx, "setup", client, "AnyName")
	if err != ErrRateLimited || wait < 9*time.Minute || wait > 10*time.Minute {
		t.Fatal("three setup failures did not lock the address for 10 minutes", wait, err)
	}
}

func TestIdentityPGOldFailuresExpire(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	client := netip.MustParseAddr("192.0.2.1")
	for range 4 {
		_ = s.RecordFailure(ctx, "login", client, "SyntheticAdmin")
	}
	if _, err := p.Exec(ctx, `UPDATE identity_login_failures SET window_start=window_start-interval '6 minutes'`); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordFailure(ctx, "login", client, "SyntheticAdmin")
	if _, err := s.CheckAttempt(ctx, "login", client, "SyntheticAdmin"); err != nil {
		t.Fatal("failures older than the window still counted")
	}
	if _, err := p.Exec(ctx, `UPDATE identity_login_failures SET locked_until=clock_timestamp()-interval '1 second', window_start=window_start-interval '6 minutes'`); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordFailure(ctx, "login", netip.MustParseAddr("192.0.2.9"), "Someone")
	if identityCount(t, p, ctx, `SELECT count(*) FROM identity_login_failures`) != 2 {
		t.Fatal("expired rows were kept")
	}
}

func TestIdentityPGMalformedStoredHashAndFailureAreStorageErrors(t *testing.T) {
	s, p, ctx := identityDatabase(t)
	identitySetup(t, s, ctx)

	var constraint string
	if err := p.QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='identity_admins'::regclass AND pg_get_constraintdef(oid) LIKE '%password_hash%' LIMIT 1`).Scan(&constraint); err != nil {
		t.Fatal("cannot locate private hash constraint")
	}
	if _, err := p.Exec(ctx, `ALTER TABLE identity_admins DROP CONSTRAINT `+pgx.Identifier{constraint}.Sanitize()); err != nil {
		t.Fatal("cannot install private corrupted-hash fixture")
	}
	if _, err := p.Exec(ctx, `UPDATE identity_admins SET password_hash='synthetic-sensitive-record'`); err != nil {
		t.Fatal("cannot corrupt private fixture hash")
	}
	if c, err := s.Credential(ctx, "SyntheticAdmin"); err != ErrStorage || c != (Credential{}) {
		t.Fatal("corrupt PHC leaked or became NotFound")
	}
	if _, err := s.Authenticate(ctx, identityToken(1)); err != ErrStorage {
		t.Fatal("corrupt PHC accepted session")
	}
	p.Close()
	if _, err := s.Credential(ctx, "SyntheticAdmin"); err != ErrStorage {
		t.Fatal("closed DB became credential absence")
	}
}

func TestIdentityPGMigrationUpgradeAndReplayPreservePriorData(t *testing.T) {
	s, p, ctx := identityDatabaseBefore(t, "0006_identity.sql")
	if _, err := p.Exec(ctx, `CREATE TABLE identity_test_prior_data(id integer PRIMARY KEY); INSERT INTO identity_test_prior_data(id) VALUES(1)`); err != nil {
		t.Fatal("cannot write private prior-data sentinel")
	}
	var before string
	if err := p.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name<'0006_identity.sql' ORDER BY name LIMIT 1`).Scan(&before); err != nil {
		t.Fatal("cannot read prior migration provenance")
	}

	var oldBoundary bool
	if err := p.QueryRow(ctx, `SELECT to_regclass('identity_admins') IS NULL AND to_regclass('user_accounts') IS NULL AND to_regclass('wireguard_cancellations') IS NULL AND to_regclass('user_wireguard_action_cancellations') IS NULL AND NOT EXISTS(SELECT 1 FROM schema_migrations WHERE name>='0006_identity.sql')`).Scan(&oldBoundary); err != nil || !oldBoundary {
		t.Fatal("previous identity migration fixture is not the actual old schema")
	}
	if err := postgres.Migrate(ctx, p); err != nil {
		t.Fatal("identity upgrade failed")
	}
	if err := postgres.Migrate(ctx, p); err != nil {
		t.Fatal("migration replay failed")
	}
	var after string
	if err := p.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE name<'0006_identity.sql' ORDER BY name LIMIT 1`).Scan(&after); err != nil || after != before || identityCount(t, p, ctx, `SELECT count(*) FROM identity_test_prior_data`) != 1 {
		t.Fatal("upgrade modified prior provenance/data")
	}
	if needed, err := s.Status(ctx); err != nil || !needed {
		t.Fatal("upgrade did not install fresh identity anchor")
	}
}
