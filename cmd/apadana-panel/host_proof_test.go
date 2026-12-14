package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/httpapi"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/platform/password"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestHostCommandsAgainstPostgreSQL(t *testing.T) {
	if os.Getenv("APADANA_HOST_PROOF") != "1" {
		t.Skip("host proof is opt-in")
	}
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("private PostgreSQL DSN file absent")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	control, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_, _ = control.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='apadana_go_test_cli' AND pid<>pg_backend_pid()`)
	_, _ = control.Exec(ctx, `DROP DATABASE IF EXISTS apadana_go_test_cli`)
	if _, err = control.Exec(ctx, `CREATE DATABASE apadana_go_test_cli`); err != nil {
		t.Fatal(err)
	}
	controlName := cfg.ConnConfig.Database
	t.Cleanup(func() {
		done, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		dropCfg := cfg.Copy()
		dropCfg.ConnConfig.Database = controlName
		drop, err := pgxpool.NewWithConfig(done, dropCfg)
		if err != nil {
			return
		}
		defer drop.Close()
		_, _ = drop.Exec(done, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='apadana_go_test_cli' AND pid<>pg_backend_pid()`)
		_, _ = drop.Exec(done, `DROP DATABASE IF EXISTS apadana_go_test_cli`)
	})
	cfg.ConnConfig.Database = "apadana_go_test_cli"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err = postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	secretHash, err := password.Hash(ctx, []byte("InitialPassword1"))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	var token [32]byte
	for i := range token {
		token[i] = byte(i + 1)
	}
	dir := os.Getenv("APADANA_PROOF_DIR")
	if dir == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			t.Fatal(homeErr)
		}
		dir = filepath.Join(home, "apadana-proof-cli")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err = os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := cfg.ConnConfig.Host
	if socket == "" || !strings.HasPrefix(socket, "/") {
		socket = "/var/run/postgresql"
	}
	configPath := filepath.Join(dir, "panel-api.json")
	body := fmt.Sprintf(`{
  "schema_version": 2,
  "node_id": "11111111-1111-4111-8111-111111111111",
  "interface_id": "22222222-2222-4222-8222-222222222222",
  "origin": "http://127.0.0.1:18443",
  "listen_address": "127.0.0.1:18443",
  "postgres": {"socket_directory": %q, "database": "apadana_go_test_cli", "user": %q, "max_conns": 4},
  "local_node_socket": %q,
  "runtime_directory": %q,
  "secret_keyring_file": %q
}`, socket, cfg.ConnConfig.User, filepath.Join(dir, "node.sock"), filepath.Join(dir, "state"), filepath.Join(dir, "keyring"))
	if err = os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := setupLink([]string{"--config", configPath}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "http://127.0.0.1:18443/setup?token=") {
		t.Fatal(code, out.String(), errOut.String())
	}
	if _, err = ids.Setup(ctx, "FirstAdmin", secretHash, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := setupLink([]string{"--config", configPath}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "an administrator already exists") {
		t.Fatal(code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	secretPath := filepath.Join(dir, "admin-secret")
	if err = os.WriteFile(secretPath, []byte("NewPassword99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := hostUser("reset-admin", []string{"--config", configPath, "--username", "ProofAdmin", "--password-file", secretPath}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "Username: ProofAdmin") || strings.Contains(out.String(), "NewPassword99") {
		t.Fatal(code, out.String(), errOut.String())
	}
	if !proofLogin(t, pool, "ProofAdmin", "NewPassword99", 200) {
		t.Fatal("login after reset")
	}
	if _, err = pool.Exec(ctx, `UPDATE identity_admins SET enabled=false WHERE username='ProofAdmin'`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := hostUser("reset-admin", []string{"--config", configPath, "--password", "NewPassword99"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "Username: ProofAdmin") {
		t.Fatal(code, out.String(), errOut.String())
	}
	if !proofLogin(t, pool, "ProofAdmin", "NewPassword99", 200) {
		t.Fatal("disabled admin was not recovered")
	}
	if _, err = pool.Exec(ctx, `UPDATE identity_admins SET mfa_enabled=true WHERE username='ProofAdmin'`); err != nil {
		t.Fatal(err)
	}
	if proofLogin(t, pool, "ProofAdmin", "NewPassword99", 200) {
		t.Fatal("mfa stayed open")
	}
	out.Reset()
	errOut.Reset()
	if code := hostUser("mfa-disable", []string{"--config", configPath}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "two-factor authentication is off") {
		t.Fatal(code, out.String(), errOut.String())
	}
	if !proofLogin(t, pool, "ProofAdmin", "NewPassword99", 200) {
		t.Fatal("login after mfa-disable")
	}
	out.Reset()
	errOut.Reset()
	if code := hostUser("ui-port", []string{"--config", configPath, "18444"}, &out, &errOut); code != 0 {
		t.Fatal(code, out.String(), errOut.String())
	}
	var port int
	if err = pool.QueryRow(ctx, `SELECT ui_port FROM panel_settings WHERE id=1`).Scan(&port); err != nil || port != 18444 {
		t.Fatal(port, err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(saved), "18444") {
		t.Fatal(err, string(saved))
	}
	info, err := os.Stat(configPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO panel_ssl_bindings(surface, hostname, mode, status) VALUES ('panel','panel.example.com','manual','active'), ('subscription','sub.example.com','manual','active')`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := hostUser("domain-lock-reset", []string{"--config", configPath}, &out, &errOut); code != 0 {
		t.Fatal(code, out.String(), errOut.String())
	}
	var left int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM panel_ssl_bindings`).Scan(&left); err != nil || left != 1 {
		t.Fatal(left, err)
	}
	out.Reset()
	errOut.Reset()
	if code := hostUser("ssl-disable", []string{"--config", configPath, "--surface", "all"}, &out, &errOut); code != 0 {
		t.Fatal(code, out.String(), errOut.String())
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM panel_ssl_bindings`).Scan(&left); err != nil || left != 0 {
		t.Fatal(left, err)
	}
	out.Reset()
	errOut.Reset()
	if code := hostUser("info", []string{"--config", configPath}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "admin: ProofAdmin") || !strings.Contains(out.String(), "18444") {
		t.Fatal(code, out.String(), errOut.String())
	}
}

func proofLogin(t *testing.T, pool *pgxpool.Pool, username, secret string, want int) bool {
	t.Helper()
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := httpapi.NewAuthHandler(ids, httpapi.AuthConfig{Origin: "http://127.0.0.1:18443", MaxInFlight: 4})
	if err != nil {
		t.Fatal(err)
	}
	httpapi.SetLoginAdmit(nil)
	httpapi.SetExtraLoginOrigin(nil)
	raw, _ := json.Marshal(map[string]string{"username": username, "password": secret})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(raw))
	req.Host = "127.0.0.1:18443"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code == want
}
