package resellersvc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"apadana.local/apadana/internal/platform/postgres"
)

type statementCount struct{ calls atomic.Int64 }

func (c *statementCount) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.calls.Add(1)
	return ctx
}

func (c *statementCount) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func closeDatabase(t *testing.T) (*pgxpool.Pool, *statementCount, context.Context) {
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("NOT_RUN: explicit private PostgreSQL fixture required")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("private fixture unavailable")
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	clear(raw)
	if err != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("refusing non-test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	var entropy [16]byte
	_, _ = rand.Read(entropy[:])
	schema := "reseller_close_" + hex.EncodeToString(entropy[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err = control.Exec(ctx, `CREATE SCHEMA `+quoted); err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	count := &statementCount{}
	cfg.ConnConfig.Tracer = count
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = control.Exec(context.Background(), `DROP SCHEMA `+quoted+` CASCADE`)
		control.Close()
	})
	if err = postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool, count, ctx
}

func TestRemoteUsageClosesOnlyTheChargedReseller(t *testing.T) {
	pool, count, ctx := closeDatabase(t)
	hash := "$argon2id$v=19$m=65536,t=3,p=4$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)
	if _, err := pool.Exec(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES
		('owner', $1, 'admin', 1, true, false), ('reseller1', $1, 'reseller', 1, true, false), ('reseller2', $1, 'reseller', 1, true, false)`, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resellers(id, traffic_pool_bytes, used_bytes, expires_at)
		SELECT id, CASE username WHEN 'reseller1' THEN 1000 END, CASE username WHEN 'reseller1' THEN 900 ELSE 0 END, CASE username WHEN 'reseller2' THEN clock_timestamp() - interval '1 hour' END
		FROM identity_admins WHERE role='reseller'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
		SELECT gen_random_uuid(), x.name, a.id, '{}', '{}', true, false, 1, '\x01', sha256(x.name::bytea)
		FROM (VALUES ('plain1','owner'),('res1a','reseller1'),('res1b','reseller1'),('res2a','reseller2'),('res2b','reseller2')) x(name, owner)
		JOIN identity_admins a ON a.username=x.owner`); err != nil {
		t.Fatal(err)
	}
	store, err := Open(pool, "https://panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	active := func() string {
		var out string
		if err := pool.QueryRow(ctx, `SELECT string_agg(username||':'||active, ',' ORDER BY username) FROM user_accounts`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	count.calls.Store(0)
	store.NoteRemote(ctx, "plain1", 5000)
	if got := count.calls.Load(); got > 3 {
		t.Fatalf("usage of a user without a reseller ran %d statements", got)
	}
	if got := active(); got != "plain1:true,res1a:true,res1b:true,res2a:true,res2b:true" {
		t.Fatalf("an unrelated usage note closed accounts: %s", got)
	}
	store.NoteRemote(ctx, "res1a", 200)
	if got := active(); got != "plain1:true,res1a:false,res1b:false,res2a:true,res2b:true" {
		t.Fatalf("after charging reseller1: %s", got)
	}
	store.Settle(ctx)
	if got := active(); got != "plain1:true,res1a:false,res1b:false,res2a:false,res2b:false" {
		t.Fatalf("control: the settle pass did not close the expired reseller: %s", got)
	}
}

func TestEditingAResellerExpiryIntoThePastClosesItsAccountsAtOnce(t *testing.T) {
	pool, _, ctx := closeDatabase(t)
	hash := "$argon2id$v=19$m=65536,t=3,p=4$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)
	var id int64
	if err := pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES ('reseller1', $1, 'reseller', 1, true, false) RETURNING id`, hash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resellers(id, expires_at, allowed_protocols, panel_port, sub_port) VALUES ($1, clock_timestamp() + interval '1 day', '{openvpn}', 20001, 20002)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
		SELECT gen_random_uuid(), x, $1, '{}', '{}', true, false, 1, '\x01', sha256(x::bytea) FROM unnest(ARRAY['res1a','res1b']) x`, id); err != nil {
		t.Fatal(err)
	}
	store, err := Open(pool, "https://panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	active := func() string {
		var out string
		if err := pool.QueryRow(ctx, `SELECT string_agg(username||':'||active||':'||reseller_hold, ',' ORDER BY username) FROM user_accounts`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	later := time.Now().Add(48 * time.Hour)
	if _, err = store.Update(ctx, id, "", Record{Expires: &later, TouchExpires: true}); err != nil {
		t.Fatal(err)
	}
	if got := active(); got != "res1a:true:false,res1b:true:false" {
		t.Fatalf("control: a future expiry closed accounts: %s", got)
	}
	past := time.Now().Add(-time.Hour)
	if _, err = store.Update(ctx, id, "", Record{Expires: &past, TouchExpires: true}); err != nil {
		t.Fatal(err)
	}
	if got := active(); got != "res1a:false:true,res1b:false:true" {
		t.Fatalf("an expiry edited into the past left accounts open until the next pass: %s", got)
	}
	if _, err = store.Update(ctx, id, "", Record{Expires: &later, TouchExpires: true}); err != nil {
		t.Fatal(err)
	}
	if got := active(); got != "res1a:true:false,res1b:true:false" {
		t.Fatalf("lifting the expiry did not reopen accounts: %s", got)
	}
}
