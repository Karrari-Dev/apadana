package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/platform/password"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMenuAndBackupOnPostgreSQL(t *testing.T) {
	if os.Getenv("APADANA_HOST_PROOF") != "1" {
		t.Skip("host proof is opt-in")
	}
	if _, err := os.Stat("/etc/apadana"); err == nil {
		t.Fatal("refusing to replace /etc/apadana")
	}
	if _, err := exec.Command("getent", "passwd", "apadana").Output(); err == nil {
		t.Fatal("refusing to replace the apadana account")
	}
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	base, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	control, err := pgxpool.NewWithConfig(ctx, base.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	var exists bool
	if err = control.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname='apadana')`).Scan(&exists); err != nil || exists {
		t.Fatal("refusing to replace database apadana", exists, err)
	}
	if err = control.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='apadana')`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		if _, err = control.Exec(ctx, `CREATE ROLE apadana LOGIN NOSUPERUSER`); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { removeHostProof() })
	if out, err := exec.Command("sudo", "-n", "useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--home-dir", "/var/lib/apadana", "apadana").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	if _, err = control.Exec(ctx, `CREATE DATABASE apadana OWNER apadana`); err != nil {
		t.Fatal(err)
	}
	cfg := base.Copy()
	cfg.ConnConfig.Database = "apadana"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = postgres.Migrate(ctx, pool); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `GRANT CONNECT ON DATABASE apadana TO apadana; GRANT USAGE ON SCHEMA public TO apadana; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO apadana; GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO apadana; REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM apadana; GRANT SELECT ON schema_migrations TO apadana`); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	secretHash, err := password.Hash(ctx, []byte("InitialPassword1"))
	if err != nil {
		pool.Close()
		t.Fatal(err)
	}
	ids, err := identity.NewStore(pool)
	if err != nil {
		pool.Close()
		t.Fatal(err)
	}
	var token [32]byte
	for i := range token {
		token[i] = byte(i + 1)
	}
	if _, err = ids.Setup(ctx, "FirstAdmin", secretHash, token, time.Now().Add(time.Hour)); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE identity_admins SET mfa_enabled=true WHERE username='FirstAdmin'`); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO panel_ssl_bindings(surface, hostname, mode, status) VALUES ('panel','panel.example.com','manual','active'), ('subscription','sub.example.com','manual','active')`); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	if proofLogin(t, pool, "FirstAdmin", "InitialPassword1", 200) {
		pool.Close()
		t.Fatal("mfa stayed open before the menu")
	}
	for _, dir := range []string{"/etc/apadana", "/var/lib/apadana/api", "/var/lib/apadana/openvpn", "/run/apadana"} {
		if out, err := exec.Command("sudo", "-n", "mkdir", "-p", dir).CombinedOutput(); err != nil {
			pool.Close()
			t.Fatal(dir, string(out), err)
		}
	}
	if out, err := exec.Command("sudo", "-n", "ln", "-sfn", "/var/run/postgresql", "/run/apadana/postgresql").CombinedOutput(); err != nil {
		pool.Close()
		t.Fatal(string(out), err)
	}
	unit := "/etc/systemd/system/apadana-postgresql.service"
	pgBin := os.Getenv("APADANA_POSTGRES_BIN")
	if pgBin == "" {
		matches, _ := filepath.Glob("/usr/lib/postgresql/*/bin/postgres")
		if len(matches) > 0 {
			pgBin = matches[len(matches)-1]
		}
	}
	if pgBin == "" {
		if found, err := exec.LookPath("postgres"); err == nil {
			pgBin = found
		}
	}
	if pgBin == "" {
		pool.Close()
		t.Fatal("postgres binary")
	}
	writeRoot(t, unit, []byte("[Service]\nExecStart="+pgBin+"\n"))
	writeRoot(t, "/var/lib/apadana/openvpn/proof.txt", []byte("proof-line\n"))
	if out, err := exec.Command("sudo", "-n", "chmod", "640", "/var/lib/apadana/openvpn/proof.txt").CombinedOutput(); err != nil {
		pool.Close()
		t.Fatal(string(out), err)
	}
	body := `{
  "schema_version": 2,
  "node_id": "11111111-1111-4111-8111-111111111111",
  "interface_id": "22222222-2222-4222-8222-222222222222",
  "origin": "http://127.0.0.1:18443",
  "listen_address": "127.0.0.1:18443",
  "postgres": {"socket_directory": "/var/run/postgresql", "database": "apadana", "user": "apadana", "max_conns": 4},
  "local_node_socket": "/var/lib/apadana/api/node.sock",
  "runtime_directory": "/var/lib/apadana/api",
  "secret_keyring_file": "/var/lib/apadana/api/keyring"
}`
	configPath := "/etc/apadana/panel-api.json"
	writeRoot(t, configPath, []byte(body))
	if out, err := exec.Command("sudo", "-n", "chown", "apadana:apadana", configPath).CombinedOutput(); err != nil {
		pool.Close()
		t.Fatal(string(out), err)
	}
	if out, err := exec.Command("sudo", "-n", "chmod", "600", configPath).CombinedOutput(); err != nil {
		pool.Close()
		t.Fatal(string(out), err)
	}
	bin := "/opt/apadana-panel-proof"
	build := exec.Command("go", "build", "-o", "/tmp/apadana-panel-proof", "./cmd/apadana-panel")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		pool.Close()
		t.Fatal(string(out), err)
	}
	if out, err := exec.Command("sudo", "-n", "install", "-m", "755", "/tmp/apadana-panel-proof", bin).CombinedOutput(); err != nil {
		pool.Close()
		t.Fatal(string(out), err)
	}
	script := repoRoot(t) + "/scripts/apadana"
	menu := runMenu(t, script, bin, "2\nMenuAdmin\nMenuPassword99\nMenuPassword99\n\n3\n18455\n\n6\n\n9\nyes\n\n7\nYES\n\n8\nyes\n\n12\n\n13\n\n0\n")
	for _, want := range []string{"Username: MenuAdmin", "port: 18455", "admin: MenuAdmin", "origin: http://127.0.0.1:18455", "two-factor authentication is off", "https off: all", "https off: panel", "an administrator already exists", "Goodbye."} {
		if !strings.Contains(menu, want) {
			pool.Close()
			t.Fatal("missing "+want+"\n", menu)
		}
	}
	var username string
	var port, left int
	var mfa bool
	if err = pool.QueryRow(ctx, `SELECT username, mfa_enabled FROM identity_admins WHERE role='admin'`).Scan(&username, &mfa); err != nil || username != "MenuAdmin" || mfa {
		pool.Close()
		t.Fatal(username, mfa, err)
	}
	if err = pool.QueryRow(ctx, `SELECT ui_port FROM panel_settings WHERE id=1`).Scan(&port); err != nil || port != 18455 {
		pool.Close()
		t.Fatal(port, err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM panel_ssl_bindings`).Scan(&left); err != nil || left != 0 {
		pool.Close()
		t.Fatal(left, err)
	}
	if !proofLogin(t, pool, "MenuAdmin", "MenuPassword99", 200) {
		pool.Close()
		t.Fatal("login after the menu")
	}
	pool.Close()
	writeRoot(t, "/etc/apadana/marker.txt", []byte("marker-line\n"))
	if out, err := exec.Command("sudo", "-n", "chmod", "640", "/etc/apadana/marker.txt").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	backupMenu := runMenu(t, script, bin, "10\n\n0\n")
	archive := ""
	for _, line := range strings.Split(backupMenu, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasSuffix(fields[len(fields)-1], ".tar.gz") {
			continue
		}
		archive = fields[len(fields)-1]
	}
	if archive == "" {
		t.Fatal(backupMenu)
	}
	if out, err := exec.Command("sudo", "-n", "rm", "-f", "/var/lib/apadana/openvpn/proof.txt", "/etc/apadana/marker.txt").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	if _, err = control.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='apadana' AND pid<>pg_backend_pid()`); err != nil {
		t.Fatal(err)
	}
	if _, err = control.Exec(ctx, `DROP DATABASE apadana`); err != nil {
		t.Fatal(err)
	}
	if _, err = control.Exec(ctx, `CREATE DATABASE apadana OWNER apadana`); err != nil {
		t.Fatal(err)
	}
	restoreOut := runMenu(t, script, bin, "11\n"+archive+"\nyes\n\n0\n")
	if !strings.Contains(restoreOut, "restored") {
		t.Fatal(restoreOut)
	}
	again, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if err = again.QueryRow(ctx, `SELECT username FROM identity_admins WHERE role='admin'`).Scan(&username); err != nil || username != "MenuAdmin" {
		notes, _ := exec.Command("sudo", "-n", "bash", "-c", "for f in /var/lib/apadana/l2tp/backup-out/*.status; do echo \"$f\"; cat \"$f\"; done").CombinedOutput()
		t.Fatal(username, err, string(restoreOut), string(notes))
	}
	if err = again.QueryRow(ctx, `SELECT ui_port FROM panel_settings WHERE id=1`).Scan(&port); err != nil || port != 18455 {
		t.Fatal(port, err, string(restoreOut))
	}
	if !proofLogin(t, again, "MenuAdmin", "MenuPassword99", 200) {
		t.Fatal("login after restore")
	}
	text := string(sudoCat(t, "/var/lib/apadana/openvpn/proof.txt"))
	if text != "proof-line\n" {
		t.Fatal(text)
	}
	mode := sudoMode(t, "/var/lib/apadana/openvpn/proof.txt")
	if mode != "640" {
		t.Fatal(mode)
	}
	saved := string(sudoCat(t, configPath))
	if !strings.Contains(saved, "18455") {
		t.Fatal(saved)
	}
	if sudoMode(t, configPath) != "600" {
		t.Fatal(sudoMode(t, configPath))
	}
	marker := string(sudoCat(t, "/etc/apadana/marker.txt"))
	if marker != "marker-line\n" || sudoMode(t, "/etc/apadana/marker.txt") != "600" {
		t.Fatal(marker, sudoMode(t, "/etc/apadana/marker.txt"))
	}
	bad := filepath.Join(t.TempDir(), "bad.tar.gz")
	if err = os.WriteFile(bad, []byte("not-a-backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	badOut := runMenu(t, script, bin, "11\n"+bad+"\nyes\n\n0\n")
	if !strings.Contains(badOut, "restore failed") && !strings.Contains(badOut, "backup is unreadable") {
		t.Fatal(badOut)
	}
	if strings.Contains(badOut, "\nrestored\n") {
		t.Fatal(badOut)
	}
}

func writeRoot(t *testing.T, path string, body []byte) {
	t.Helper()
	tmp := filepath.Join(t.TempDir(), "piece")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sudo", "-n", "cp", tmp, path).CombinedOutput(); err != nil {
		t.Fatal(path, string(out), err)
	}
}

func sudoCat(t *testing.T, path string) []byte {
	t.Helper()
	out, err := exec.Command("sudo", "-n", "cat", path).CombinedOutput()
	if err != nil {
		t.Fatal(path, string(out), err)
	}
	return out
}

func sudoMode(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("sudo", "-n", "stat", "-c", "%a", path).CombinedOutput()
	if err != nil {
		t.Fatal(path, string(out), err)
	}
	return strings.TrimSpace(string(out))
}

func runMenu(t *testing.T, script, bin, input string) string {
	t.Helper()
	py := filepath.Join(t.TempDir(), "menu.py")
	program := `import os, pty, select, sys, time
cli, bin, script = sys.argv[1], sys.argv[2], sys.argv[3]
pid, fd = pty.fork()
if pid == 0:
    os.environ["APADANA_PANEL_BIN"] = bin
    os.execv(cli, [cli])
os.write(fd, script.encode())
out = b""
deadline = time.time() + 90
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 1)
    if not ready:
        done, _ = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        continue
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
os.waitpid(pid, os.WNOHANG)
sys.stdout.buffer.write(out)
`
	if err := os.WriteFile(py, []byte(program), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sudo", "-n", "python3", py, script, bin, input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(string(out), err)
	}
	return string(out)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "../.."))
}

func removeHostProof() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	raw, err := os.ReadFile(file)
	if err == nil {
		if cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw))); err == nil {
			if control, err := pgxpool.NewWithConfig(ctx, cfg); err == nil {
				_, _ = control.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='apadana' AND pid<>pg_backend_pid()`)
				_, _ = control.Exec(ctx, `DROP DATABASE IF EXISTS apadana`)
				control.Close()
			}
		}
	}
	_, _ = exec.Command("sudo", "-n", "userdel", "apadana").CombinedOutput()
	args := append([]string{"-n", "rm", "-rf"}, proofCleanupPaths()...)
	_, _ = exec.Command("sudo", args...).CombinedOutput()
}

func proofCleanupPaths() []string {
	return []string{"/etc/apadana", "/run/apadana", "/var/lib/apadana", "/etc/systemd/system/apadana-postgresql.service", "/opt/apadana-panel-proof", "/tmp/apadana-panel-proof"}
}

func TestMenuProofCleanupRemovesTheStateDirectory(t *testing.T) {
	found := false
	for _, path := range proofCleanupPaths() {
		if strings.HasPrefix(path, "/var/lib/apadana/") {
			t.Fatal(path)
		}
		if path == "/var/lib/apadana" {
			found = true
		}
	}
	if !found {
		t.Fatal("state directory stays behind")
	}
	root := t.TempDir()
	state := filepath.Join(root, "apadana")
	if err := os.MkdirAll(filepath.Join(state, "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "api", "privkey.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
