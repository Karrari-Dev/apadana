//go:build linux

package ocserv

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/platform/atomicfile"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/daemonlog"
)

func PrepareProduct(dir string) error {
	if !exactProductDir(dir) {
		return ErrInvalid
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return ErrDaemon
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return ErrInvalid
	}
	failed := true
	defer func() {
		if failed {
			_ = os.RemoveAll(dir)
		}
	}()
	if err = writeExactProductScript(dir); err != nil {
		return err
	}
	if err = writeCertificateFor(dir, 825*24*time.Hour, nil); err != nil {
		return ErrDaemon
	}
	if err = os.WriteFile(filepath.Join(dir, "passwd"), nil, 0600); err != nil {
		return ErrDaemon
	}
	body := renderConfig(dir, ProductSettings())
	if strings.Contains(body, "0.0.0.0:443") || strings.Contains(body, "tcp-port = 443\n") {
		return ErrInvalid
	}
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), []byte(body), 0600); err != nil {
		return ErrDaemon
	}
	port, err := ProductPort(dir)
	passwd, statErr := os.Stat(filepath.Join(dir, "passwd"))
	if err != nil || port != ProductSettings().Port || statErr != nil || passwd.Size() != 0 {
		return ErrInvalid
	}
	failed = false
	return nil
}

func writeExactProductScript(dir string) error {
	if !exactProductDir(dir) || strings.Contains(dir, "'") {
		return ErrInvalid
	}
	body := connectScriptBody(dir)
	path := filepath.Join(dir, "connect")
	if err := os.WriteFile(path, body, 0700); err != nil {
		return ErrDaemon
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, body) {
		return ErrDaemon
	}
	down := disconnectScriptBody(dir)
	downPath := filepath.Join(dir, "disconnect")
	if err = os.WriteFile(downPath, down, 0700); err != nil {
		return ErrDaemon
	}
	stored, err = os.ReadFile(downPath)
	if err != nil || !bytes.Equal(stored, down) {
		return ErrDaemon
	}
	return nil
}

func exactProductDir(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") {
		return false
	}
	clean := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	return clean == "/var/lib/apadana/ocserv"
}

func WriteService(dir, username string, password []byte, s Settings) error {
	secret := append([]byte(nil), password...)
	defer clear(secret)
	if !validSettings(s) || reservedDirectory(dir) || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") || !command.ValidLoginName(username) || !PasswordAccepted(secret) {
		return ErrInvalid
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return ErrDaemon
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return ErrInvalid
	}
	if err = writeConnectScript(dir); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	if err = writeCertificate(dir); err != nil {
		_ = os.RemoveAll(dir)
		return ErrDaemon
	}
	if err = writePassword(dir, username, secret); err != nil {
		_ = os.RemoveAll(dir)
		return ErrDaemon
	}
	body := renderConfig(dir, s)
	if strings.Contains(body, string(secret)) || strings.Contains(body, "0.0.0.0:443") {
		_ = os.RemoveAll(dir)
		return ErrInvalid
	}
	if err = os.WriteFile(filepath.Join(dir, "ocserv.conf"), []byte(body), 0600); err != nil {
		_ = os.RemoveAll(dir)
		return ErrDaemon
	}
	stored, err := os.ReadFile(filepath.Join(dir, "passwd"))
	if err != nil || bytes.Contains(stored, secret) {
		clear(stored)
		_ = os.RemoveAll(dir)
		return ErrInvalid
	}
	clear(stored)
	script, err := os.ReadFile(filepath.Join(dir, "connect"))
	if err != nil || bytes.Contains(script, secret) {
		_ = os.RemoveAll(dir)
		return ErrInvalid
	}
	return nil
}

func writeCertificate(dir string) error {
	return writeCertificateFor(dir, 48*time.Hour, nil)
}

func writeCertificateFor(dir string, life time.Duration, names []string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ErrDaemon
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return ErrDaemon
	}
	now := time.Now().UTC()
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	var dns []string
	for _, name := range names {
		if !validCertificateName(name) {
			return ErrInvalid
		}
		if ip := net.ParseIP(name); ip != nil {
			ips = append(ips, ip)
			continue
		}
		dns = append(dns, name)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: ips, DNSNames: dns, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return ErrDaemon
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return ErrDaemon
	}
	if err = os.WriteFile(filepath.Join(dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		return ErrDaemon
	}
	return os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
}

func AlignProduct(dir, host string) (bool, error) {
	if !exactProductDir(dir) || (host != "" && !validCertificateName(host)) {
		return false, ErrInvalid
	}
	if err := os.MkdirAll(filepath.Join(dir, "per-user"), 0700); err != nil {
		return false, ErrDaemon
	}
	if err := clearPerUserCeilings(dir); err != nil {
		return false, err
	}
	if err := writeConnectScript(dir); err != nil {
		return false, err
	}
	confPath := filepath.Join(dir, "ocserv.conf")
	current, err := os.ReadFile(confPath)
	if err != nil {
		return false, ErrDaemon
	}
	tcp, udp := installedPorts(current)
	want := []byte(installedConfig(dir, tcp, udp))
	changed := false
	if !bytes.Equal(current, want) {
		next := confPath + ".next"
		if err = os.WriteFile(next, want, 0600); err != nil {
			return false, ErrDaemon
		}
		if err = os.Rename(next, confPath); err != nil {
			_ = os.Remove(next)
			return false, ErrDaemon
		}
		changed = true
	}
	if host == "" || certificateHasName(dir, host) {
		return changed, nil
	}
	if err = writeCertificateFor(dir, 825*24*time.Hour, []string{host}); err != nil {
		return false, err
	}
	return true, nil
}

func clearPerUserCeilings(dir string) error {
	root := filepath.Join(dir, "per-user")
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrDaemon
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(root, entry.Name())
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return ErrDaemon
		}
		if !bytes.HasPrefix(body, []byte("max-same-clients = ")) {
			continue
		}
		if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
			return ErrDaemon
		}
	}
	return nil
}

func certificateHasName(dir, host string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.Subject.CommonName != "127.0.0.1" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, have := range cert.IPAddresses {
			if have.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, name := range cert.DNSNames {
		if name == host {
			return true
		}
	}
	return false
}

func ApplyLogins(dir string, logins []Login) error {
	if _, err := ProductPort(dir); err != nil || !validLogins(logins) {
		return ErrInvalid
	}
	current := filepath.Join(dir, "passwd")
	existing, err := os.ReadFile(current)
	if err != nil && !os.IsNotExist(err) {
		return ErrDaemon
	}
	defer clear(existing)
	stored, err := RenderPasswd(existing, logins)
	if err != nil {
		return ErrDaemon
	}
	defer clear(stored)
	if !validRenderedPasswd(stored, logins) {
		return ErrInvalid
	}
	if bytes.Equal(stored, existing) {
		return nil
	}
	if err = atomicfile.Write(current, stored, 0600); err != nil {
		return ErrDaemon
	}
	return nil
}

func writePassword(dir, username string, password []byte) error {
	return writePasswordFile(filepath.Join(dir, "passwd"), username, password)
}

func writePasswordFile(path, username string, password []byte) error {
	bin, err := exec.LookPath("ocpasswd")
	if err != nil {
		return ErrDaemon
	}
	line := append(append([]byte(nil), password...), '\n')
	input := append(append([]byte(nil), line...), line...)
	defer clear(line)
	defer clear(input)
	cmd := exec.Command(bin, "-c", path, "-g", "users", username)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Run(); err != nil || bytes.Contains(stderr.Bytes(), password) {
		clear(stderr.Bytes())
		return ErrDaemon
	}
	clear(stderr.Bytes())
	return nil
}

type Running struct {
	cmd                    *exec.Cmd
	done                   chan struct{}
	dir                    string
	port                   int
	shapedMu               sync.Mutex
	shaped                 map[string]shapedSession
	swept                  bool
	loadedMu               sync.Mutex
	loadedConf, loadedCert string
	usersMu                sync.Mutex
	usersAt                time.Time
	users                  map[string][]map[string]any
}

func Start(dir string, port int) (*Running, error) {
	bin, err := exec.LookPath("ocserv")
	if err != nil || !runnableDirectory(dir) {
		return nil, ErrDaemon
	}
	conf, err := os.ReadFile(filepath.Join(dir, "ocserv.conf"))
	if err != nil {
		return nil, ErrDaemon
	}
	cert, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		return nil, ErrDaemon
	}
	leaf, err := listenerCertificate(cert)
	if err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "ocserv.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, ErrDaemon
	}
	if stale, globErr := filepath.Glob(filepath.Join(dir, "ocserv.sock.*")); globErr == nil {
		for _, path := range stale {
			_ = os.Remove(path)
		}
	}
	cmd := exec.Command(bin, "--foreground", "--debug", "2", "--config", filepath.Join(dir, "ocserv.conf"))
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		logFile.Close()
		return nil, ErrDaemon
	}
	running := &Running{
		cmd: cmd, done: make(chan struct{}), dir: dir, port: port,
		loadedConf: fileSum(conf), loadedCert: fileSum(cert),
	}
	go daemonlog.Cap(logFile, daemonlog.Limit, daemonlog.Every, running.done)
	go func() {
		_ = cmd.Wait()
		logFile.Close()
		close(running.done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-running.done:
			return nil, ErrDaemon
		default:
		}
		if _, statErr := os.Stat(filepath.Join(dir, "occtl.sock")); statErr == nil {
			if running.waitForCertificate(leaf, deadline) {
				return running, nil
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	running.Stop()
	return nil, ErrDaemon
}

func listenerCertificate(cert []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(cert)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, ErrDaemon
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrDaemon
	}
	return leaf, nil
}

func (r *Running) waitForCertificate(leaf *x509.Certificate, deadline time.Time) bool {
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	config := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(r.port))
	for time.Now().Before(deadline) {
		select {
		case <-r.done:
			return false
		default:
		}
		dialer := &net.Dialer{Deadline: deadline, Timeout: 250 * time.Millisecond}
		conn, err := tls.DialWithDialer(dialer, "tcp", address, config)
		if err == nil {
			peer := conn.ConnectionState().PeerCertificates
			_ = conn.Close()
			if len(peer) != 0 && leaf.Equal(peer[0]) {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (r *Running) markCertificateChanged() error {
	// ocserv compares file timestamps with the load time at whole-second precision.
	nextSecond := time.Now().Truncate(time.Second).Add(time.Second)
	timer := time.NewTimer(time.Until(nextSecond))
	defer timer.Stop()
	select {
	case <-r.done:
		return ErrDaemon
	case <-timer.C:
	}
	now := time.Now()
	for _, name := range []string{"server.key", "server.crt"} {
		if err := os.Chtimes(filepath.Join(r.dir, name), now, now); err != nil {
			return ErrDaemon
		}
	}
	return nil
}

func fileSum(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (r *Running) ReloadIfStale() error {
	if r == nil || r.cmd == nil || r.cmd.Process == nil {
		return ErrDaemon
	}
	r.loadedMu.Lock()
	defer r.loadedMu.Unlock()
	select {
	case <-r.done:
		return ErrDaemon
	default:
	}
	conf, err := os.ReadFile(filepath.Join(r.dir, "ocserv.conf"))
	if err != nil {
		return ErrDaemon
	}
	cert, err := os.ReadFile(filepath.Join(r.dir, "server.crt"))
	if err != nil {
		return ErrDaemon
	}
	confSum, certSum := fileSum(conf), fileSum(cert)
	if r.loadedConf == confSum && r.loadedCert == certSum {
		return nil
	}
	var leaf *x509.Certificate
	if r.loadedCert != certSum {
		leaf, err = listenerCertificate(cert)
		if err != nil {
			return err
		}
		if err = r.markCertificateChanged(); err != nil {
			return err
		}
	}
	if err = r.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		return ErrDaemon
	}
	if leaf != nil && !r.waitForCertificate(leaf, time.Now().Add(5*time.Second)) {
		return ErrDaemon
	}
	r.loadedConf, r.loadedCert = confSum, certSum
	return nil
}

func (r *Running) Done() <-chan struct{} { return r.done }

func (r *Running) Stop() {
	if r == nil || r.cmd == nil || r.cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-r.done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL)
		<-r.done
	}
}
