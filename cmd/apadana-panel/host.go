package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/app/panelapi"
	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/panel/backup"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panelsettings"
	"github.com/jackc/pgx/v5/pgxpool"
)

func hostCommand(name string, args []string, out, errOut io.Writer) int {
	if name == "backup" || name == "restore" {
		return hostRoot(name, args, out, errOut)
	}
	if os.Geteuid() == 0 {
		exe, err := os.Executable()
		if err != nil {
			return 1
		}
		args, secret, ok := rootSecretArgs(name, args)
		if !ok {
			_, _ = fmt.Fprintln(errOut, "password file was rejected")
			return 1
		}
		argv := append([]string{"-u", "apadana", "--", exe, name}, args...)
		cmd := exec.Command("runuser", argv...)
		if secret != "" {
			cmd.Stdin = strings.NewReader(secret + "\n")
		}
		cmd.Stdout = out
		cmd.Stderr = errOut
		if err = cmd.Run(); err != nil {
			return 1
		}
		return 0
	}
	return hostUser(name, args, out, errOut)
}

func hostRoot(name string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "/etc/apadana/panel-api.json", "")
	file := fs.String("file", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		_, _ = fmt.Fprintf(errOut, "usage: apadana-panel %s --config <file>\n", name)
		return 2
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel configuration is unreadable")
		return 1
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		_, _ = fmt.Fprintln(errOut, "panel configuration is unreadable")
		return 1
	}
	runtime, _ := doc["runtime_directory"].(string)
	if runtime == "" {
		_, _ = fmt.Fprintln(errOut, "panel configuration is unreadable")
		return 1
	}
	account, err := user.Lookup("apadana")
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel account is missing")
		return 1
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	journal := filepath.Join(filepath.Dir(runtime), "local-node")
	id, err := backup.NewID()
	if err != nil {
		return 1
	}
	switch name {
	case "backup":
		backup.RunCommand(journal, uid, gid, "create:"+id)
		archive := filepath.Join(backup.OutputDir(runtime), id+".tar.gz")
		if _, err = os.Stat(archive); err != nil {
			_, _ = fmt.Fprintln(errOut, "backup failed")
			return 1
		}
		_, _ = fmt.Fprintln(out, archive)
		return 0
	case "restore":
		if *file == "" {
			_, _ = fmt.Fprintln(errOut, "usage: apadana-panel restore --config <file> --file <archive>")
			return 2
		}
		stored := filepath.Join(backup.OutputDir(runtime), id+".tar.gz")
		if err = copyFile(*file, stored); err != nil || os.Chown(stored, uid, gid) != nil {
			_, _ = fmt.Fprintln(errOut, "backup is unreadable")
			return 1
		}
		job, err := backup.NewID()
		if err != nil {
			return 1
		}
		start, code := stopPanelForRestore(errOut)
		if code != 0 {
			return code
		}
		defer start()
		runHostCommand(journal, uid, gid, "restore:stored:"+job+":"+id)
		token := concludeRestore(runtime, job, journal, uid, gid)
		if token != "ok" {
			_, _ = fmt.Fprintln(errOut, "restore failed")
			return 1
		}
		restartRestoredRuntime()
		_, _ = fmt.Fprintln(out, "restored")
		return 0
	default:
		return 2
	}
}

func hostUser(name string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "/etc/apadana/panel-api.json", "")
	username := fs.String("username", "", "")
	secret := fs.String("password", "", "")
	secretFile := fs.String("password-file", "", "")
	surface := fs.String("surface", "all", "")
	if fs.Parse(args) != nil {
		_, _ = fmt.Fprintf(errOut, "usage: apadana-panel %s --config <file>\n", name)
		return 2
	}
	if name == "reset-admin" && (fs.NArg() != 0 || (*secret == "") == (*secretFile == "")) {
		_, _ = fmt.Fprintln(errOut, "usage: apadana-panel reset-admin --config <file> (--password <secret> | --password-file <file>) [--username <name>]")
		return 2
	}
	cfg, err := panelapi.Load(*path)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel configuration is unreadable")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := panelapi.OpenPool(ctx, cfg.Postgres)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel database is unavailable")
		return 1
	}
	defer pool.Close()
	switch name {
	case "reset-admin":
		password := *secret
		if *secretFile == "-" {
			password, err = readSecret(os.Stdin)
			if err != nil {
				_, _ = fmt.Fprintln(errOut, "password file was rejected")
				return 1
			}
		} else if *secretFile != "" {
			password, err = readSecretFile(*secretFile)
			if err != nil {
				_, _ = fmt.Fprintln(errOut, "password file was rejected")
				return 1
			}
		}
		store, err := identity.NewStore(pool)
		if err != nil {
			_, _ = fmt.Fprintln(errOut, "panel database is unavailable")
			return 1
		}
		if problem := identity.PasswordProblem(password); problem != "" {
			_, _ = fmt.Fprintln(errOut, problem)
			return 1
		}
		got, err := store.ResetPrimary(ctx, *username, password)
		if errors.Is(err, identity.ErrInvalid) {
			_, _ = fmt.Fprintln(errOut, "username was rejected")
			return 1
		}
		if errors.Is(err, identity.ErrConflict) {
			_, _ = fmt.Fprintln(errOut, "username already taken")
			return 1
		}
		if err != nil {
			_, _ = fmt.Fprintln(errOut, "no administrator exists")
			return 1
		}
		_, _ = fmt.Fprintf(out, "Primary admin credentials updated.\n  Username: %s\nYou can now log in. (MFA was cleared if it was enabled.)\n", got)
		return 0
	case "mfa-disable":
		store, err := identity.NewStore(pool)
		if err != nil {
			return 1
		}
		if err = store.ClearPrimaryMFA(ctx); err != nil {
			_, _ = fmt.Fprintln(errOut, "no administrator exists")
			return 1
		}
		_, _ = fmt.Fprintln(out, "two-factor authentication is off")
		return 0
	case "ssl-disable", "domain-lock-reset":
		which := *surface
		if name == "domain-lock-reset" {
			which = "panel"
		}
		if err = disableSSL(ctx, pool, which); err != nil {
			_, _ = fmt.Fprintln(errOut, "https was not changed")
			return 1
		}
		_, _ = fmt.Fprintf(out, "https off: %s\n", which)
		return 0
	case "ui-port":
		if fs.NArg() != 1 {
			_, _ = fmt.Fprintln(errOut, "usage: apadana-panel ui-port --config <file> <port>")
			return 2
		}
		port, err := strconv.Atoi(fs.Arg(0))
		if err != nil || port < 1024 || port > 65535 {
			_, _ = fmt.Fprintln(errOut, "port must be 1024-65535")
			return 1
		}
		if port == nodeendpoint.Port {
			_, _ = fmt.Fprintln(errOut, "TCP 8000 is reserved for the node API")
			return 1
		}
		if err = applyPort(ctx, pool, *path, cfg, port); err != nil {
			_, _ = fmt.Fprintln(errOut, "port was not changed")
			return 1
		}
		_, _ = fmt.Fprintf(out, "port: %d\n", port)
		return 0
	case "info":
		return printInfo(ctx, pool, cfg, out)
	default:
		_, _ = fmt.Fprintf(errOut, "usage: apadana-panel %s --config <file>\n", name)
		return 2
	}
}

func disableSSL(ctx context.Context, pool *pgxpool.Pool, surface string) error {
	switch surface {
	case "panel", "subscription", "reseller", "all":
	default:
		return panelsettings.ErrInvalid
	}
	query := `DELETE FROM panel_ssl_bindings WHERE surface=$1 AND reseller_id=0`
	arg := surface
	if surface == "reseller" {
		_, err := pool.Exec(ctx, `DELETE FROM panel_ssl_bindings WHERE reseller_id<>0`)
		return err
	}
	if surface == "all" {
		_, err := pool.Exec(ctx, `DELETE FROM panel_ssl_bindings`)
		return err
	}
	_, err := pool.Exec(ctx, query, arg)
	return err
}

func applyPort(ctx context.Context, pool *pgxpool.Pool, path string, cfg panelapi.Config, port int) error {
	if port == nodeendpoint.Port {
		return panelsettings.ErrInvalid
	}
	tag, err := pool.Exec(ctx, `UPDATE panel_settings SET
		subscription_ui_port=CASE WHEN subscription_ui_port=ui_port THEN $1 ELSE subscription_ui_port END,
		ui_port=$1 WHERE id=1 AND (subscription_ui_port=ui_port OR subscription_ui_port<>$1)`, port)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return panelsettings.ErrFixed
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return os.ErrInvalid
	}
	origin := cfg.Origin
	parsed, err := url.Parse(origin)
	if err != nil {
		return err
	}
	host := parsed.Hostname()
	parsed.Host = net.JoinHostPort(host, strconv.Itoa(port))
	next, err := json.Marshal(parsed.String())
	if err != nil {
		return err
	}
	doc["origin"] = next
	listenHost, _, err := net.SplitHostPort(cfg.ListenAddress)
	if err != nil {
		listenHost = "0.0.0.0"
	}
	listen, err := json.Marshal(net.JoinHostPort(listenHost, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	doc["listen_address"] = listen
	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	body = append(body, '\n')
	tmp := path + ".part"
	if err = os.WriteFile(tmp, body, 0o600); err != nil {
		f, openErr := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o600)
		if openErr != nil {
			return err
		}
		_, writeErr := f.Write(body)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		return os.Chmod(path, 0o600)
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type panelEndpointInfo struct {
	PanelURL string
	SubURL   string
	Origin   string
}

func resolvePanelEndpoints(origin, address, subAddress, prefix, panelSSLHost, subSSLHost string, port, sub int) panelEndpointInfo {
	parsed, _ := url.Parse(origin)
	originScheme := "http"
	originHost := ""
	originPort := ""
	if parsed != nil {
		if parsed.Scheme == "https" {
			originScheme = "https"
		}
		originHost = parsed.Hostname()
		originPort = parsed.Port()
	}
	panelPort := port
	if panelPort <= 0 && originPort != "" {
		if v, err := strconv.Atoi(originPort); err == nil {
			panelPort = v
		}
	}
	panelScheme := originScheme
	panelHost := address
	if panelHost == "" {
		panelHost = originHost
	}
	if panelSSLHost != "" {
		panelScheme = "https"
		panelHost = panelSSLHost
	}
	subScheme := "http"
	subHost := subAddress
	if subHost == "" {
		subHost = address
	}
	if subHost == "" {
		subHost = originHost
	}
	if subSSLHost != "" {
		subScheme = "https"
		subHost = subSSLHost
	} else if sub > 0 && sub == panelPort && panelScheme == "https" {
		subScheme = "https"
		subHost = panelHost
	}
	displayOrigin := origin
	if panelSSLHost != "" {
		p := ""
		if panelPort > 0 {
			p = strconv.Itoa(panelPort)
		} else if originPort != "" {
			p = originPort
		}
		if p != "" && p != "443" {
			displayOrigin = "https://" + net.JoinHostPort(panelSSLHost, p)
		} else {
			displayOrigin = "https://" + panelSSLHost
		}
	}
	panelAuthority := panelHost
	if panelPort > 0 {
		panelAuthority = net.JoinHostPort(panelHost, strconv.Itoa(panelPort))
	}
	subAuthority := subHost
	if sub > 0 {
		subAuthority = net.JoinHostPort(subHost, strconv.Itoa(sub))
	}
	normalizedPrefix := strings.Trim(strings.TrimSpace(prefix), "/")
	if normalizedPrefix != "" {
		normalizedPrefix = "/" + normalizedPrefix
	}
	return panelEndpointInfo{
		PanelURL: fmt.Sprintf("%s://%s%s", panelScheme, panelAuthority, normalizedPrefix),
		SubURL:   fmt.Sprintf("%s://%s", subScheme, subAuthority),
		Origin:   displayOrigin,
	}
}

func loadPanelEndpoints(ctx context.Context, pool *pgxpool.Pool, cfg panelapi.Config) panelEndpointInfo {
	var address, subAddress, prefix string
	var port, sub int
	_ = pool.QueryRow(ctx, `SELECT COALESCE(server_address,''), ui_port, subscription_ui_port, COALESCE(path_prefix,''), COALESCE(subscription_server_address,'') FROM panel_settings WHERE id=1`).Scan(&address, &port, &sub, &prefix, &subAddress)
	var panelSSLHost, subSSLHost string
	rows, err := pool.Query(ctx, `SELECT surface, hostname FROM panel_ssl_bindings WHERE reseller_id=0 AND status='active' ORDER BY is_primary DESC, id ASC`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var surface, host string
			if rows.Scan(&surface, &host) != nil {
				continue
			}
			if surface == "panel" && panelSSLHost == "" {
				panelSSLHost = host
			} else if surface == "subscription" && subSSLHost == "" {
				subSSLHost = host
			}
		}
	}
	return resolvePanelEndpoints(cfg.Origin, address, subAddress, prefix, panelSSLHost, subSSLHost, port, sub)
}

func printInfo(ctx context.Context, pool *pgxpool.Pool, cfg panelapi.Config, out io.Writer) int {
	var admin string
	_ = pool.QueryRow(ctx, `SELECT username FROM identity_admins WHERE role='admin' AND enabled ORDER BY id LIMIT 1`).Scan(&admin)
	if admin == "" {
		admin = "none"
	}
	ep := loadPanelEndpoints(ctx, pool, cfg)
	_, _ = fmt.Fprintf(out, "panel: %s\n", ep.PanelURL)
	_, _ = fmt.Fprintf(out, "subscription: %s\n", ep.SubURL)
	_, _ = fmt.Fprintf(out, "admin: %s\n", admin)
	_, _ = fmt.Fprintf(out, "origin: %s\n", ep.Origin)
	_, _ = fmt.Fprintf(out, "config: /etc/apadana/panel-api.json\n")
	rows, err := pool.Query(ctx, `SELECT l.name, n.agent_version, n.status FROM remote_nodes n JOIN user_locations l ON l.id=n.id ORDER BY n.id`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var name, version, status string
			if rows.Scan(&name, &version, &status) == nil {
				_, _ = fmt.Fprintf(out, "node: %s %s %s\n", name, status, version)
			}
		}
	}
	return 0
}

var panelService = func(action string) error {
	return exec.Command("systemctl", action, "apadana-panel.service").Run()
}

func stopPanelForRestore(errOut io.Writer) (func(), int) {
	wasRunning := panelService("is-active") == nil
	if !wasRunning {
		return func() {}, 0
	}
	if panelService("stop") != nil && panelService("is-active") == nil {
		_, _ = fmt.Fprintln(errOut, "restore failed")
		return func() {}, 1
	}
	return func() { _ = panelService("start") }, 0
}

var applyRestoreSSL = backup.ApplySSL
var runHostCommand = backup.RunCommand
var restartRestoredRuntime = backup.RestartRuntimeServices

func concludeRestore(runtime, job, journal string, uid, gid int) string {
	token := restoreStatus(runtime, job)
	if token != "ssl" {
		return token
	}
	cmd := "commit:" + job
	if applyRestoreSSL(filepath.Join(backup.OutputDir(runtime), job+".ssl")) != nil {
		cmd = "rollback:" + job
	}
	runHostCommand(journal, uid, gid, cmd)
	return restoreStatus(runtime, job)
}

func rootSecretArgs(name string, args []string) ([]string, string, bool) {
	if name != "reset-admin" {
		return args, "", true
	}
	next := make([]string, 0, len(args))
	secret := ""
	for i := 0; i < len(args); i++ {
		path := ""
		switch {
		case (args[i] == "--password-file" || args[i] == "-password-file") && i+1 < len(args):
			path = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--password-file="):
			path = strings.TrimPrefix(args[i], "--password-file=")
		case strings.HasPrefix(args[i], "-password-file="):
			path = strings.TrimPrefix(args[i], "-password-file=")
		default:
			next = append(next, args[i])
			continue
		}
		if path == "-" || secret != "" {
			return nil, "", false
		}
		text, err := readSecretFile(path)
		if err != nil {
			return nil, "", false
		}
		secret = text
		next = append(next, "--password-file", "-")
	}
	return next, secret, true
}

func readSecret(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 1027))
	if err != nil {
		return "", err
	}
	return secretText(raw)
}

func readSecretFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return "", errors.New("rejected")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("rejected")
	}
	return secretText(raw)
}

func secretText(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 1026 {
		return "", errors.New("rejected")
	}
	text := strings.TrimRight(string(raw), "\r\n")
	if text == "" || len(text) > 1024 || strings.ContainsAny(text, "\r\n") {
		return "", errors.New("rejected")
	}
	return text, nil
}

func restoreStatus(runtime, job string) string {
	raw, err := os.ReadFile(filepath.Join(backup.OutputDir(runtime), job+".status"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err = os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err = io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func isHost(name string) bool {
	switch name {
	case "reset-admin", "ui-port", "ssl-disable", "domain-lock-reset", "mfa-disable", "info", "backup", "restore":
		return true
	default:
		return false
	}
}
