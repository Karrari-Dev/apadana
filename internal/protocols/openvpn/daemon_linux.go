//go:build linux

package openvpn

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/daemonlog"
)

func (*Running) String() string                 { return redacted }
func (*Running) GoString() string               { return redacted }
func (*Running) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type Running struct {
	cmd       *exec.Cmd
	device    string
	log       string
	exited    chan struct{}
	once      sync.Once
	waitErr   error
	shapedMu  sync.Mutex
	shaped    map[string]shapedPeer
	rates     map[string]*int64
	freshMark time.Time
	statusMu  sync.Mutex
	statusAt  time.Time
	statusOf  string
	parsedOf  string
	parsed    []LiveSession
}

func Start(bin, dir string) (*Running, error) {
	running, err := begin(bin, dir, "server.conf")
	if err != nil {
		return nil, ErrDaemon
	}
	if err = running.WaitReady(12 * time.Second); err != nil || waitSocket(filepath.Join(dir, "mgmt.sock")) != nil {
		running.Stop()
		return nil, ErrDaemon
	}
	return running, nil
}

func (r *Running) SessionUsage(name string) (Traffic, error) {
	if r == nil || !command.ValidID(name) {
		return Traffic{}, ErrInvalid
	}
	_, upload, download, found, err := r.readClientUsage(name)
	if err != nil || !found {
		return Traffic{}, ErrDaemon
	}
	return Traffic{UploadBytes: upload, DownloadBytes: download}, nil
}

func (r *Running) RecordedUsage(name string) (accounting.Sample, error) {
	if r == nil || !command.ValidID(name) {
		return accounting.Sample{}, ErrInvalid
	}
	sample, ok, err := recordedSample(filepath.Dir(r.log), name)
	if err != nil || !ok {
		return accounting.Sample{}, ErrInvalid
	}
	return sample, nil
}

func (r *Running) EnforceLimit(name string, limit Limit) (accounting.Sample, bool, error) {
	if r == nil || !command.ValidID(name) {
		return accounting.Sample{}, false, ErrInvalid
	}
	upload, download, live, err := r.observedUsage(name)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if err = r.reconcileSlots(name); err != nil {
		return accounting.Sample{}, false, err
	}
	closed, err := LimitClosed(limit, upload, download)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	dir := filepath.Dir(r.log)
	if err = writeConnectionCap(dir, name, limit.Connections); err != nil {
		return accounting.Sample{}, false, err
	}
	if closed {
		if live {
			sample, closeErr := r.CloseSession(name)
			return sample, closeErr == nil, closeErr
		}
		if err = holdClient(dir, name); err != nil {
			return accounting.Sample{}, false, err
		}
		sample, ok, err := recordedSample(dir, name)
		if err != nil || !ok {
			return accounting.Sample{}, err == nil, err
		}
		return sample, true, nil
	}
	held, err := clientHeld(dir, name)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if held {
		if err = r.ResumeSession(name); err != nil {
			return accounting.Sample{}, false, err
		}
	}

	liveRows, readErr := r.readClientUsages(name)
	if readErr != nil {
		return accounting.Sample{}, false, readErr
	}
	if len(liveRows) > 0 {
		if _, err = commitSessionRows(dir, name, liveRows); err != nil {
			return accounting.Sample{}, false, err
		}
	}
	if err = foldEndedSessions(dir, name, liveRows, time.Now()); err != nil {
		return accounting.Sample{}, false, err
	}
	sample, ok, err := recordedSample(dir, name)
	if err != nil || !ok {
		return accounting.Sample{}, false, err
	}
	return sample, false, nil
}

func (r *Running) observedUsage(name string) (int64, int64, bool, error) {
	liveRows, err := r.readClientUsages(name)
	if err != nil {
		return 0, 0, false, err
	}
	dir := filepath.Dir(r.log)
	if err = absorbOpenVPNFinal(dir, name, liveRows); err != nil {
		return 0, 0, false, err
	}
	var totalUp, totalDown int64
	var projectErr error
	if err = viewUsage(dir, func(_ map[string]int64, rows []usageRow) {
		totalUp, totalDown, projectErr = projectLiveUsage(rows, name, liveRows)
	}); err != nil {
		return 0, 0, false, err
	}
	if err = projectErr; err != nil {
		return 0, 0, false, err
	}
	return totalUp, totalDown, len(liveRows) > 0, nil
}

func clientHeld(dir, name string) (bool, error) {
	body, err := os.ReadFile(filepath.Join(dir, "held"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, ErrInvalid
	}
	return lineHeld(body, name), nil
}

func (r *Running) CloseSession(name string) (accounting.Sample, error) {
	if r == nil || !command.ValidID(name) {
		return accounting.Sample{}, ErrInvalid
	}
	dir := filepath.Dir(r.log)
	var sample accounting.Sample
	stored := false
	for i := 0; i < 2; i++ {
		rows, err := r.readClientUsages(name)
		if err != nil {
			return accounting.Sample{}, err
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			sample, err = commitSessionUsage(dir, name, row.id, row.upload, row.download)
			if err != nil {
				return accounting.Sample{}, err
			}
			stored = true
		}
	}
	if !stored {
		existing, ok, err := recordedSample(dir, name)
		if err != nil {
			return accounting.Sample{}, err
		}
		if !ok {
			if err = holdClient(dir, name); err != nil {
				return accounting.Sample{}, err
			}
			if err = r.killSession(name); err != nil {
				return accounting.Sample{}, err
			}
			return accounting.Sample{}, ErrDaemon
		}
		sample = existing
	}
	if err := holdClient(dir, name); err != nil {
		return accounting.Sample{}, err
	}
	if err := r.killSession(name); err != nil {
		return accounting.Sample{}, err
	}
	return sample, nil
}

func (r *Running) reconcileSlots(name string) error {
	sessions, err := r.statusSessions()
	if err != nil {
		return err
	}
	live := make(map[string]bool)
	for _, session := range sessions {
		if session.Name == name && session.Virtual != "" {
			live[session.Virtual] = true
		}
	}
	dir := filepath.Join(filepath.Dir(r.log), "live", name)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrDaemon
	}
	for _, entry := range entries {
		if live[entry.Name()] {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			if os.IsNotExist(infoErr) {
				continue
			}
			return ErrDaemon
		}
		if time.Since(info.ModTime()) < 15*time.Second {
			continue
		}
		if err = os.Remove(filepath.Join(dir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return ErrDaemon
		}
	}
	return nil
}

func (r *Running) readClientUsage(name string) (string, int64, int64, bool, error) {
	body, err := r.status()
	if err != nil {
		return "", 0, 0, false, ErrDaemon
	}
	return parseStatusUsage(body, name)
}

func (r *Running) readClientUsages(name string) ([]usageRow, error) {
	body, err := r.status()
	if err != nil {
		return nil, ErrDaemon
	}
	return parseStatusClients(body, name)
}

func (r *Running) AccountTotals() (map[string]Traffic, error) {
	if r == nil {
		return nil, ErrInvalid
	}
	body, err := r.status()
	if err != nil {
		return nil, ErrDaemon
	}
	live, err := parseAllStatusUsage(body)
	if err != nil {
		return nil, err
	}
	_, stored, err := loadUsage(filepath.Dir(r.log))
	if err != nil {
		return nil, err
	}
	names := map[string]struct{}{}
	for _, row := range stored {
		names[row.name] = struct{}{}
	}
	for _, row := range live {
		names[row.name] = struct{}{}
	}
	out := make(map[string]Traffic, len(names))
	for name := range names {
		var rows []usageRow
		for _, row := range live {
			if row.name == name {
				rows = append(rows, row)
			}
		}
		upload, download, err := projectLiveUsage(stored, name, rows)
		if err != nil {
			return nil, err
		}
		out[name] = Traffic{UploadBytes: upload, DownloadBytes: download}
	}
	return out, nil
}

func (r *Running) Sessions() ([]LiveSession, error) {
	if r == nil {
		return nil, ErrInvalid
	}
	body, err := r.status()
	if err != nil {
		return nil, ErrDaemon
	}
	return parseLiveSessions(body)
}

func (r *Running) killSession(name string) error {
	defer r.forgetStatus()
	body, err := r.management("kill "+name+"\n", true)
	if err != nil {
		return ErrDaemon
	}
	if strings.Contains(body, "SUCCESS") || strings.Contains(body, "not found") {
		return nil
	}
	return ErrDaemon
}

func (r *Running) DisconnectClient(clientID string) error {
	if r == nil || !canonicalID(clientID) {
		return ErrInvalid
	}
	defer r.forgetStatus()
	body, err := r.management("client-kill "+clientID+"\n", true)
	if err != nil {
		return ErrDaemon
	}
	if strings.Contains(body, "SUCCESS") || strings.Contains(body, "not found") {
		return nil
	}
	return ErrDaemon
}

func (r *Running) ResumeSession(name string) error {
	if r == nil {
		return ErrInvalid
	}
	return releaseClient(filepath.Dir(r.log), name)
}

func (r *Running) SessionOpen(name string) (bool, error) {
	if r == nil || !command.ValidID(name) {
		return false, ErrInvalid
	}
	body, err := r.status()
	if err != nil {
		return false, ErrDaemon
	}
	prefix := "CLIENT_LIST," + name + ","
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true, nil
		}
	}
	return false, nil
}

func (r *Running) WaitReady(timeout time.Duration) error {
	if r == nil {
		return ErrDaemon
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-r.exited:
			return ErrDaemon
		default:
		}
		if fileContains(r.log, "Initialization Sequence Completed") {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ErrDaemon
}

func (r *Running) Done() <-chan struct{} { return r.exited }

func (r *Running) Stop() {
	if r == nil {
		return
	}
	r.once.Do(r.halt)
}

func begin(bin, dir, config string) (*Running, error) {
	if bin == "" || strings.ContainsAny(bin, " \t\r\n") {
		return nil, ErrDaemon
	}
	device, err := readDevice(dir, config)
	if err != nil {
		return nil, ErrDaemon
	}
	logPath := filepath.Join(dir, "service.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0600)
	if err != nil {
		return nil, ErrDaemon
	}
	cmd := exec.Command(bin, "--cd", dir, "--config", filepath.Join(dir, config), "--writepid", filepath.Join(dir, "service.pid"))
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, ErrDaemon
	}
	running := &Running{cmd: cmd, device: device, log: logPath, exited: make(chan struct{})}
	go daemonlog.Cap(logFile, daemonlog.Limit, daemonlog.Every, running.exited)
	go func() {
		running.waitErr = cmd.Wait()
		_ = logFile.Close()
		close(running.exited)
	}()
	return running, nil
}

func (r *Running) halt() {
	pid := 0
	if r.cmd != nil && r.cmd.Process != nil {
		pid = r.cmd.Process.Pid
		_ = syscall.Kill(-pid, syscall.SIGTERM)
	}
	select {
	case <-r.exited:
	case <-time.After(3 * time.Second):
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		select {
		case <-r.exited:
		case <-time.After(2 * time.Second):
		}
	}
	if validDevice(r.device) {
		_ = exec.Command("ip", "link", "delete", "dev", r.device).Run()
	}
}

func readDevice(dir, config string) (string, error) {
	body, err := os.ReadFile(filepath.Join(dir, config))
	if err != nil {
		return "", ErrDaemon
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "dev ") {
			name := strings.TrimSpace(strings.TrimPrefix(line, "dev "))
			if validDevice(name) {
				return name, nil
			}
		}
	}
	return "", ErrDaemon
}

func waitSocket(path string) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := os.Chmod(path, 0600); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return ErrDaemon
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (r *Running) status() (string, error) {
	r.statusMu.Lock()
	defer r.statusMu.Unlock()
	if !r.statusAt.IsZero() && time.Since(r.statusAt) < time.Second {
		return r.statusOf, nil
	}
	body, err := r.management("status 2\n", true)
	if err != nil {
		return "", err
	}
	r.statusAt, r.statusOf = time.Now(), body
	return body, nil
}

func (r *Running) statusSessions() ([]LiveSession, error) {
	body, err := r.status()
	if err != nil {
		return nil, ErrDaemon
	}
	r.statusMu.Lock()
	defer r.statusMu.Unlock()
	if r.parsed != nil && r.parsedOf == body {
		return r.parsed, nil
	}
	sessions, err := parseLiveSessions(body)
	if err != nil {
		return nil, err
	}
	r.parsedOf, r.parsed = body, sessions
	return sessions, nil
}

func (r *Running) forgetStatus() {
	r.statusMu.Lock()
	r.statusAt, r.statusOf = time.Time{}, ""
	r.statusMu.Unlock()
}

func (r *Running) management(cmd string, untilEnd bool) (string, error) {
	conn, err := net.DialTimeout("unix", filepath.Join(filepath.Dir(r.log), "mgmt.sock"), 2*time.Second)
	if err != nil {
		return "", ErrDaemon
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", ErrDaemon
	}
	if _, err = io.WriteString(conn, cmd); err != nil {
		return "", ErrDaemon
	}
	body, err := readManagement(bufio.NewReader(conn), untilEnd)
	if err != nil {
		return "", ErrDaemon
	}
	return body, nil
}

func readManagement(reader *bufio.Reader, untilEnd bool) (string, error) {
	var b strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		if _, err = b.WriteString(line); err != nil {
			return "", err
		}
		trim := strings.TrimSpace(line)
		if !untilEnd || trim == "END" || strings.HasPrefix(trim, "ERROR") || strings.HasPrefix(trim, "SUCCESS") || b.Len() > 64<<20 {
			if b.Len() > 64<<20 {
				return "", ErrDaemon
			}
			return b.String(), nil
		}
	}
}

func ApplyTrust(dir string, server Leaf, logins []Login) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !safePath(abs) || !validLeaf(server) || !validLogins(logins) {
		return ErrInvalid
	}
	sum, err := trustDigest(server)
	if err != nil {
		return ErrInvalid
	}
	trustState.mu.Lock()
	defer trustState.mu.Unlock()
	certSame, err := sameCertificate(abs, server)
	if err != nil {
		return err
	}
	same, err := SameTrust(abs, server, logins)
	if err != nil {
		return err
	}
	if !same {
		if err = ReplaceTrust(abs, server, logins); err != nil {
			return err
		}
	}
	if err = installAuthScript(abs); err != nil {
		return err
	}
	if err = writeSerialFile(abs, logins); err != nil {
		return err
	}
	if certSame && !trustState.dirty && same && (!trustState.ready || trustState.dir != abs || trustState.sum != sum) {
		trustState.dir = abs
		trustState.sum = sum
		trustState.ready = true
		trustState.dirty = false
		return nil
	}
	if trustState.ready && !trustState.dirty && trustState.dir == abs && trustState.sum == sum && certSame {
		return nil
	}
	if err = ReloadService(abs); err != nil {
		trustState.dirty = trustState.dirty || !certSame
		trustState.ready = false
		return ErrDaemon
	}
	trustState.dir = abs
	trustState.sum = sum
	trustState.ready = true
	trustState.dirty = false
	return nil
}

func trustDigest(server Leaf) ([32]byte, error) {
	var out [32]byte
	if !validLeaf(server) {
		return out, ErrInvalid
	}
	key, err := x509.MarshalPKCS8PrivateKey(server.Key)
	if err != nil {
		return out, ErrInvalid
	}
	defer clear(key)
	sum := sha256.New()
	_, _ = sum.Write(server.CA.Raw)
	_, _ = sum.Write(server.Cert.Raw)
	_, _ = sum.Write(key)
	copy(out[:], sum.Sum(nil))
	return out, nil
}

var trustState struct {
	mu    sync.Mutex
	dir   string
	sum   [32]byte
	ready bool
	dirty bool
}

func ReloadService(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !safePath(abs) {
		return ErrDaemon
	}
	raw, err := os.ReadFile(filepath.Join(abs, "service.pid"))
	if err != nil || len(raw) == 0 || len(raw) > 16 {
		return ErrDaemon
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid < 2 {
		return ErrDaemon
	}
	cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	config := filepath.Join(abs, "server.conf")
	if err != nil || !bytes.Contains(cmd, []byte("openvpn")) || !bytes.Contains(cmd, []byte(config)) {
		return ErrDaemon
	}
	if err = syscall.Kill(pid, syscall.SIGHUP); err != nil {
		return ErrDaemon
	}
	return nil
}

func fileContains(path, needle string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	buf := make([]byte, 1<<20)
	n, _ := file.Read(buf)
	return bytes.Contains(buf[:n], []byte(needle))
}
