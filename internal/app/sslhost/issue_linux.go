//go:build linux

package sslhost

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func Run(req Request) error {
	return runIn(Root, req)
}

func runIn(root string, req Request) error {
	if req.Hostname == "" || (req.Surface != "panel" && req.Surface != "subscription") {
		return ErrRequest
	}
	dir := Dir(root, req.Surface, req.ResellerID, req.Hostname)
	stage := StagePrepare
	progress := func(next Stage) {
		stage = next
		if req.Renew {
			return
		}
		if WriteProgress(dir, "pending", "", stage) == nil {
			if uid, gid, ok := materialOwner(); ok {
				ownDirectories(dir, uid, gid)
			}
		}
	}
	if err := issue(req, dir, progress); err != nil {
		if req.Renew && Present(dir) {
			return err
		}
		_ = WriteProgress(dir, "error", PublicError(err.Error()), stage)
		own(dir)
		return err
	}
	return nil
}

func issue(req Request, dir string, progress func(Stage)) error {
	progress(StagePrepare)
	web := filepath.Join(dir, "acme-www")
	if err := os.MkdirAll(filepath.Join(web, ".well-known", "acme-challenge"), 0755); err != nil {
		return errors.New(issuePrepare)
	}
	progress(StageListener)
	server, err := listenChallenges(web)
	if err != nil {
		return err
	}
	defer server.Close()
	if err = preflight(req.Hostname, web, progress); err != nil {
		return err
	}
	bin, err := certbot(progress)
	if err != nil {
		return err
	}
	config := filepath.Join(dir, "acme")
	name := "apadana-" + req.Surface + "-" + strings.ReplaceAll(req.Hostname, ".", "-")
	progress(StageACME)
	if req.Renew {
		return finishProgress(dir, filepath.Join(config, "live", name), req.Hostname, runCertbot(bin, []string{"renew", "--webroot", "--webroot-path", web, "--config-dir", config, "--work-dir", filepath.Join(dir, "acme-work"), "--logs-dir", filepath.Join(dir, "acme-logs"), "--cert-name", name, "--non-interactive"}), progress)
	}
	args := []string{"certonly", "--webroot", "--webroot-path", web, "--config-dir", config, "--work-dir", filepath.Join(dir, "acme-work"), "--logs-dir", filepath.Join(dir, "acme-logs"), "--cert-name", name, "-d", req.Hostname, "--non-interactive", "--agree-tos", "--preferred-challenges", "http"}
	if _, err = os.Stat(filepath.Join(config, "live", name)); err == nil {
		args = append(args, "--force-renewal")
	}
	if req.Email != "" {
		args = append(args, "--email", req.Email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	return finishProgress(dir, filepath.Join(config, "live", name), req.Hostname, runCertbot(bin, args), progress)
}

func finish(dir, live, hostname string, err error) error {
	return finishProgress(dir, live, hostname, err, func(Stage) {})
}

func finishProgress(dir, live, hostname string, err error, progress func(Stage)) error {
	if err != nil {
		return err
	}
	progress(StageValidate)
	cert, certErr := os.ReadFile(filepath.Join(live, "fullchain.pem"))
	key, keyErr := os.ReadFile(filepath.Join(live, "privkey.pem"))
	if certErr != nil || keyErr != nil {
		return errors.New(issueCertFiles)
	}
	if err := validateIssuedPair(hostname, cert, key, time.Now()); err != nil {
		return err
	}
	progress(StageActivate)
	if err = Write(dir, string(cert), string(key)); err != nil {
		return errors.New(issueSave)
	}
	own(dir)
	if err = WriteProgress(dir, "active", "", StageActivate); err != nil {
		return errors.New(issueSave)
	}
	return nil
}

func validateIssuedPair(hostname string, cert, key []byte, now time.Time) error {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return errors.New(IssueCertPair)
	}
	for i, der := range pair.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return errors.New(IssueCertPair)
		}
		if now.Before(parsed.NotBefore) || !now.Before(parsed.NotAfter) {
			return errors.New(issueCertDates)
		}
		if i == 0 && parsed.VerifyHostname(hostname) != nil {
			return errors.New(issueCertHost)
		}
	}
	return nil
}

type issueOutput struct {
	text []byte
}

func (o *issueOutput) Write(p []byte) (int, error) {
	const limit = 64 * 1024
	if len(p) >= limit {
		o.text = append(o.text[:0], p[len(p)-limit:]...)
		return len(p), nil
	}
	if drop := len(o.text) + len(p) - limit; drop > 0 {
		copy(o.text, o.text[drop:])
		o.text = o.text[:len(o.text)-drop]
	}
	o.text = append(o.text, p...)
	return len(p), nil
}

func runCertbot(bin string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 5 * time.Second
	out := &issueOutput{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return errors.New(issueTimeout)
		}
		return errors.New(PublicError(string(out.text)))
	}
	return nil
}

func installedCertbot() (string, error) {
	for _, path := range []string{"/usr/bin/certbot", "/usr/local/bin/certbot"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 {
			return path, nil
		}
	}
	return exec.LookPath("certbot")
}

func runAPT(limit time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	aptArgs := append(append([]string{}, args...), "-o", "Acquire::http::Timeout=20", "-o", "Acquire::https::Timeout=20", "-o", "DPkg::Lock::Timeout=15")
	cmd := exec.CommandContext(ctx, name, aptArgs...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	return cmd.Run()
}

func ensureCertbot(find func() (string, error), run func(time.Duration, string, ...string) error) (string, error) {
	if path, err := find(); err == nil {
		return path, nil
	}
	if err := run(90*time.Second, "apt-get", "update", "-o", "APT::Update::Error-Mode=any", "-o", "Acquire::Retries=0"); err != nil {
		return "", errors.New(issueAPTUpdate)
	}
	if err := run(2*time.Minute, "apt-get", "install", "-y", "--no-install-recommends", "certbot"); err != nil {
		return "", errors.New(issueAPTInstall)
	}
	path, err := find()
	if err != nil {
		return "", errors.New(issueAPTInstall)
	}
	return path, nil
}

func certbot(progress func(Stage)) (string, error) {
	return prepareCertbot(installedCertbot, runAPT, progress)
}

func prepareCertbot(find func() (string, error), run func(time.Duration, string, ...string) error, progress func(Stage)) (string, error) {
	progress(StageCertbot)
	return ensureCertbot(find, func(limit time.Duration, name string, args ...string) error {
		switch args[0] {
		case "update":
			progress(StagePackageIndex)
		case "install":
			progress(StagePackageInstall)
		}
		return run(limit, name, args...)
	})
}

func listenChallenges(web string) (*http.Server, error) {
	listener, err := net.Listen("tcp", ":80")
	if err != nil {
		return nil, errors.New(issuePortBusy)
	}
	challenge := filepath.Join(web, ".well-known", "acme-challenge")
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if r.URL.Path == prefix || !strings.HasPrefix(r.URL.Path, prefix) {
			closeConn(w)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, prefix)
		if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
			closeConn(w)
			return
		}
		http.ServeFile(w, r, filepath.Join(challenge, name))
	}), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	return server, nil
}

func closeConn(w http.ResponseWriter) {
	hijack, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	conn, _, err := hijack.Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func preflight(hostname, web string, progress func(Stage)) error {
	progress(StageDNS)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, hostname)
	if err != nil || len(addresses) == 0 {
		return errors.New(issueDNS)
	}
	progress(StageReachability)
	buf := make([]byte, 12)
	if _, err = rand.Read(buf); err != nil {
		return errors.New(issuePrepare)
	}
	token := "apadana-preflight-" + hex.EncodeToString(buf)
	path := filepath.Join(web, ".well-known", "acme-challenge", token)
	if err = os.WriteFile(path, []byte(token), 0644); err != nil {
		return errors.New(issuePrepare)
	}
	defer os.Remove(path)
	local := map[string]bool{}
	ifaces, _ := net.InterfaceAddrs()
	for _, iface := range ifaces {
		ip, _, err := net.ParseCIDR(iface.String())
		if err == nil {
			local[ip.String()] = true
		}
	}
	for _, address := range addresses {
		if address.IP.IsLoopback() || local[address.IP.String()] {
			loopback := "::1"
			if address.IP.To4() != nil {
				loopback = "127.0.0.1"
			}
			if challengeOK(ctx, loopback, hostname, token) {
				return nil
			}
		}
	}
	for _, address := range addresses {
		if challengeOK(ctx, address.String(), hostname, token) {
			return nil
		}
	}
	return errors.New(issuePortReach)
}

func challengeOK(ctx context.Context, address, hostname, token string) bool {
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(address, "80")+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return false
	}
	request.Host = hostname
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 128))
	return response.StatusCode == http.StatusOK && string(body) == token
}

func materialOwner() (int, int, bool) {
	info, err := os.Stat("/var/lib/apadana/api")
	if err != nil {
		return 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

func own(dir string) {
	uid, gid, ok := materialOwner()
	if !ok {
		return
	}
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		_ = os.Chown(path, uid, gid)
		if info.IsDir() {
			_ = os.Chmod(path, 0700)
		}
		return nil
	})
	ownDirectories(dir, uid, gid)
	_ = os.Chmod(filepath.Join(dir, "fullchain.pem"), 0644)
	_ = os.Chmod(filepath.Join(dir, "privkey.pem"), 0640)
}

func ownDirectories(dir string, uid, gid int) {
	for current := dir; current == Root || strings.HasPrefix(current, Root+"/"); current = filepath.Dir(current) {
		_ = os.Chown(current, uid, gid)
		if current == Root {
			break
		}
		_ = os.Chmod(current, 0700)
	}
}
