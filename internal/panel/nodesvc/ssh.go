package nodesvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"

	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana"
	"apadana.local/apadana/scripts"
	"golang.org/x/crypto/ssh"

	"github.com/jackc/pgx/v5"
)

type jobControl struct {
	mu     sync.Mutex
	cancel map[string]context.CancelFunc
}

func (s *Service) remember(id string, cancel context.CancelFunc) {
	s.jobs.mu.Lock()
	s.jobs.cancel[id] = cancel
	s.jobs.mu.Unlock()
}

func (s *Service) forget(id string) {
	s.jobs.mu.Lock()
	delete(s.jobs.cancel, id)
	s.jobs.mu.Unlock()
}

func (s *Service) Cancel(id string) error {
	s.jobs.mu.Lock()
	cancel := s.jobs.cancel[id]
	s.jobs.mu.Unlock()
	if cancel == nil {
		return ErrConflict
	}
	cancel()
	return nil
}

func (s *Service) Fingerprint(ctx context.Context, host string, port int) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" || port < 1 || port > 65535 {
		return "", ErrInvalid
	}
	var fingerprint string
	cfg := &ssh.ClientConfig{
		User: "apadana",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return errors.New("host key recorded")
		},
		Timeout: 12 * time.Second,
	}
	dialer := net.Dialer{Timeout: 12 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", ErrUnreached
	}
	sshConn, _, _, err := ssh.NewClientConn(conn, net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if sshConn != nil {
		_ = sshConn.Close()
	}
	if fingerprint == "" {
		if err != nil {
			return "", ErrUnreached
		}
		return "", ErrUnreached
	}
	return fingerprint, nil
}

func (s *Service) StartProvision(ctx context.Context, in Provision) (string, int64, error) {
	clean, err := NormalizeProvision(in)
	if err != nil {
		in.clear()
		return "", 0, err
	}
	token, nodeID, err := s.createProvision(ctx, clean)
	if err != nil {
		clean.clear()
		return "", 0, err
	}
	jobID, err := s.addJob(ctx, &nodeID, "provision")
	if err != nil {
		_ = s.deleteNode(ctx, nodeID)
		clean.clear()
		return "", 0, err
	}
	password := clean.SSH.Password
	clean.SSH.Password = ""
	go s.provision(jobID, nodeID, token, password, clean)
	return jobID, nodeID, nil
}

func (s *Service) createProvision(ctx context.Context, p Provision) (string, int64, error) {
	var token string
	var id int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE user_locations IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		var err error
		id, token, err = s.insertNode(ctx, tx, p.Name, p.Region, p.Address, p.SSH.Port, p.Protocols, p.OpenVPNPort, p.OpenVPNTCPPort, p.WireGuardPort, p.AnyConnectPort, p.AnyConnectUDP, p.OpenVPNTransport, p.PanelURL)
		return err
	})
	return token, id, err
}

func (s *Service) provision(jobID string, nodeID int64, token, password string, p Provision) {
	defer func() {
		password = ""
		token = ""
		p.clear()
		s.forget(jobID)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	s.remember(jobID, cancel)
	s.appendLog(ctx, jobID, "Connecting to the node server.")
	cred := p.SSH
	cred.Password = password
	client, err := dial(ctx, p.SSH.Host, p.SSH.Port, p.SSH.Username, cred, p.SSH.Fingerprint)
	cred.Password = ""
	password = ""
	if err != nil {
		s.fail(ctx, jobID, err)
		return
	}
	defer client.Close()
	if ctx.Err() != nil {
		s.finishJob(ctx, jobID, "cancelled", "")
		return
	}
	s.appendLog(ctx, jobID, "SSH connection established.")
	binary, err := agentBinary()
	if err != nil {
		s.fail(ctx, jobID, err)
		return
	}
	if err = upload(ctx, client, binary, "/root/apadana-agent"); err != nil {
		s.fail(ctx, jobID, err)
		return
	}
	s.appendLog(ctx, jobID, "Agent file is on the node.")
	node, err := s.Get(ctx, nodeID)
	if err != nil {
		s.fail(ctx, jobID, err)
		return
	}
	p.WireGuardPool = node.WireGuardPool
	command := installCommand(p, s.pin)
	psk := panelPSK()
	if psk != "" {
		command = "export APADANA_L2TP_PSK=" + shellQuote(psk) + " && " + command
	}
	if err = runRemote(ctx, client, command, token, s.pin, psk); err != nil {
		s.fail(ctx, jobID, err)
		return
	}
	token = ""
	s.appendLog(ctx, jobID, "Node install finished.")
	if p.AssignExistingUsers {
		if _, err = s.SyncUsers(ctx, nodeID); err != nil {
			s.fail(ctx, jobID, err)
			return
		}
		s.appendLog(ctx, jobID, "Current users were assigned.")
	}
	s.finishJob(ctx, jobID, "success", "")
}

func installCommand(p Provision, certPin string) string {
	parts := []string{"chmod 0700 /root/apadana-agent && /root/apadana-agent install --non-interactive",
		"--panel", shellQuote(p.PanelURL),
		"--protocols", shellQuote(strings.Join(p.Protocols, ",")),
		"--openvpn-transport", shellQuote(p.OpenVPNTransport),
	}
	if p.OpenVPNPort > 0 {
		parts = append(parts, "--openvpn-port", strconv.Itoa(p.OpenVPNPort))
	}
	if p.OpenVPNTCPPort > 0 {
		parts = append(parts, "--openvpn-tcp-port", strconv.Itoa(p.OpenVPNTCPPort))
	}
	if p.WireGuardPort > 0 {
		parts = append(parts, "--wireguard-port", strconv.Itoa(p.WireGuardPort))
	}
	if p.WireGuardPool != "" {
		parts = append(parts, "--wireguard-pool", shellQuote(p.WireGuardPool))
	}
	if p.AnyConnectPort > 0 {
		parts = append(parts, "--anyconnect-port", strconv.Itoa(p.AnyConnectPort), "--anyconnect-udp", strconv.Itoa(p.AnyConnectUDP))
	}
	return strings.Join(parts, " ")
}

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func (s *Service) fail(ctx context.Context, jobID string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		s.finishJob(ctx, jobID, "cancelled", "")
		return
	}
	if err != nil && !secretLine(err.Error()) {
		s.appendLog(ctx, jobID, err.Error())
	}
	s.appendLog(ctx, jobID, "The node operation stopped.")
	s.finishJob(ctx, jobID, "failed", "node operation failed")
	_, _ = s.pool.Exec(ctx, `UPDATE remote_nodes n SET status='failed', updated_at=clock_timestamp() FROM node_jobs j WHERE j.id=$1 AND j.kind='provision' AND n.id=j.node_id AND n.status='provisioning'`, jobID)
}

func (s *Service) StartMaintain(ctx context.Context, nodeID int64, kind string, cred SSH, panelURL string) (string, error) {
	if cred.PrivateKey != "" || cred.AuthMethod == "key" {
		if _, err := signerFrom(cred.PrivateKey, cred.Password); err != nil {
			return "", ErrInvalid
		}
	} else if strings.TrimSpace(cred.Password) == "" {
		return "", ErrInvalid
	}
	n, err := s.Get(ctx, nodeID)
	if err != nil {
		return "", err
	}
	if cred.Host == "" {
		cred.Host = n.Address
	}
	if cred.Port == 0 {
		cred.Port = n.SSHPort
	}
	if cred.Username == "" {
		cred.Username = "root"
	}
	if strings.TrimSpace(cred.Fingerprint) == "" {
		observed, observeErr := s.Fingerprint(ctx, cred.Host, cred.Port)
		if observeErr != nil {
			return "", observeErr
		}
		cred.Fingerprint = observed
	}
	jobID, err := s.addJob(ctx, &nodeID, kind)
	if err != nil {
		return "", err
	}
	go s.maintain(jobID, n, kind, cred, panelURL)
	return jobID, nil
}

func (s *Service) maintain(jobID string, n Node, kind string, cred SSH, panelURL string) {
	host, port, user := cred.Host, cred.Port, cred.Username
	fingerprint := cred.Fingerprint
	defer func() {
		cred.Password = ""
		cred.PrivateKey = ""
		s.forget(jobID)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	s.remember(jobID, cancel)
	client, err := dial(ctx, host, port, user, cred, fingerprint)
	if kind == "decommission" && errors.Is(err, ErrUnreached) {
		s.appendLog(ctx, jobID, "The server did not answer. The panel record was kept.")
		s.fail(ctx, jobID, err)
		return
	}
	if err != nil {
		s.fail(ctx, jobID, err)
		return
	}
	defer client.Close()
	switch kind {
	case "decommission":
		s.appendLog(ctx, jobID, "Removing the node product.")
		if err = runRemote(ctx, client, "/opt/apadana/bin/apadana-agent remove || /root/apadana-agent remove", "", "", ""); err != nil {
			s.fail(ctx, jobID, err)
			return
		}
		for _, step := range decommissionOrder() {
			switch step {
			case "detach":
				err = s.detachJob(ctx, jobID)
			case "delete":
				err = s.deleteNode(ctx, n.ID)
			default:
				err = ErrInvalid
			}
			if err != nil {
				s.fail(ctx, jobID, err)
				return
			}
		}
		s.appendLog(ctx, jobID, "The node record was removed.")
	case "reconnect":
		panelURL = s.readyPanelURL(panelURL)
		if !validPanelURL(panelURL) {
			s.fail(ctx, jobID, ErrInvalid)
			return
		}
		s.appendLog(ctx, jobID, "Pointing the agent at this panel.")
		started := time.Now()
		if err = runRemote(ctx, client, "/opt/apadana/bin/apadana-agent reconnect --panel "+shellQuote(panelURL), "", "", ""); err != nil {
			s.fail(ctx, jobID, err)
			return
		}
		_, _ = s.pool.Exec(ctx, `UPDATE remote_nodes SET panel_url=$2, updated_at=clock_timestamp() WHERE id=$1`, n.ID, panelURL)
		if err = s.waitHeartbeat(ctx, n.ID, started); err != nil {
			s.fail(ctx, jobID, err)
			return
		}
	case "update_agent":
		target := apadana.ReleaseVersion()
		command, commandErr := updateNodeCommand(target, scripts.NodeUpdater)
		if commandErr != nil {
			s.fail(ctx, jobID, commandErr)
			return
		}
		s.appendLog(ctx, jobID, "Running the official node updater for v"+target+".")
		started := time.Now()
		if err = runRemoteInput(ctx, client, command, "", "", cred.Password, strings.NewReader(scripts.NodeUpdater)); err != nil {
			s.fail(ctx, jobID, err)
			return
		}
		s.appendLog(ctx, jobID, "Waiting for the node to report v"+target+".")
		if err = s.waitNodeHeartbeat(ctx, n.ID, started, target); err != nil {
			s.fail(ctx, jobID, fmt.Errorf("the installed node version could not be confirmed: %w", err))
			return
		}
	default:
		s.fail(ctx, jobID, ErrInvalid)
		return
	}
	s.finishJob(ctx, jobID, "success", "")
}

func AgentBinary() (string, error) {
	return agentBinary()
}

func ManualCommand(panel string, protocols []string, transport string, openvpn, openvpnTCP, wireguard, anyconnect, anyconnectUDP int, pool, token string) string {
	if transport == "" {
		transport = "udp"
	}
	command := installCommand(Provision{
		PanelURL: readyPanelURL(panel), Protocols: protocols, OpenVPNTransport: transport,
		OpenVPNPort: openvpn, OpenVPNTCPPort: openvpnTCP, WireGuardPort: wireguard, WireGuardPool: pool, AnyConnectPort: anyconnect, AnyConnectUDP: anyconnectUDP,
	}, "")
	command = strings.ReplaceAll(command, "/root/apadana-agent", "./apadana-agent")
	return "export APADANA_ENROLL_TOKEN=" + shellQuote(token) + " && export APADANA_L2TP_PSK=" + shellQuote(panelPSK()) + " && " + command
}

func (s *Service) readyPanelURL(raw string) string { return readyPanelURL(raw) }

func (s *Service) waitHeartbeat(ctx context.Context, id int64, started time.Time) error {
	return s.waitNodeHeartbeat(ctx, id, started, "")
}

func (s *Service) waitNodeHeartbeat(ctx context.Context, id int64, started time.Time, version string) error {
	deadline := time.Now().Add(90 * time.Second)
	for {
		var at *time.Time
		var current string
		err := s.pool.QueryRow(ctx, `SELECT last_heartbeat_at,agent_version FROM remote_nodes WHERE id=$1`, id).Scan(&at, &current)
		if err != nil {
			return err
		}
		if heartbeatMatches(at, started, current, version) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return ErrUnreached
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *Service) queueSharedKey(ctx context.Context, id int64) {
	var rotation string
	_ = s.pool.QueryRow(ctx, `SELECT id FROM l2tp_psk_rotations WHERE status IN ('pending','partial') ORDER BY sequence DESC LIMIT 1`).Scan(&rotation)
	body := struct {
		PSK      string `json:"psk"`
		Rotation string `json:"rotation_id,omitempty"`
	}{PSK: panelPSK(), Rotation: strings.TrimSpace(rotation)}
	payload, err := json.Marshal(body)
	if err != nil {
		return
	}
	_ = s.Enqueue(ctx, id, "psk", payload)
}

func panelPSK() string {
	body, err := os.ReadFile("/var/lib/apadana/l2tp/ipsec.psk")
	text := strings.TrimSpace(string(body))
	if err != nil || text == "" || strings.ContainsAny(text, "\"\\'\n\r ") {
		return "apadana"
	}
	return text
}

func agentBinary() (string, error) {
	candidates := []string{"/opt/apadana/bin/apadana-agent"}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "apadana-agent"))
	}
	for _, path := range candidates {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return path, nil
		}
	}
	return "", ErrStorage
}

func signerFrom(keyText, passphrase string) (ssh.Signer, error) {
	raw := []byte(strings.TrimSpace(keyText))
	if len(raw) == 0 {
		return nil, ErrInvalid
	}
	var parsed interface{}
	var err error
	if passphrase != "" {
		parsed, err = ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(passphrase))
	} else {
		parsed, err = ssh.ParseRawPrivateKey(raw)
	}
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(parsed)
}

func dial(ctx context.Context, host string, port int, user string, cred SSH, fingerprint string) (*ssh.Client, error) {
	var methods []ssh.AuthMethod
	if strings.TrimSpace(cred.PrivateKey) != "" {
		signer, err := signerFrom(cred.PrivateKey, cred.Password)
		if err != nil {
			return nil, ErrInvalid
		}
		methods = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else if cred.Password != "" {
		methods = []ssh.AuthMethod{ssh.Password(cred.Password)}
	} else {
		return nil, ErrInvalid
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: matchFingerprint(fingerprint),
		Timeout:         15 * time.Second,
	}
	dialer := net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, ErrUnreached
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if err != nil {
		_ = conn.Close()
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		var auth *ssh.ServerAuthError
		if errors.As(err, &auth) || strings.Contains(err.Error(), "authenticate") || strings.Contains(err.Error(), "unable to authenticate") {
			return nil, ErrLogin
		}
		if strings.Contains(err.Error(), "host key") {
			return nil, ErrConflict
		}
		return nil, ErrUnreached
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func matchFingerprint(want string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if key == nil || ssh.FingerprintSHA256(key) != want {
			return errors.New("host key mismatch")
		}
		return nil
	}
}

func upload(ctx context.Context, client *ssh.Client, local, remote string) error {
	body, err := os.ReadFile(local)
	if err != nil || len(body) == 0 {
		return ErrStorage
	}
	session, err := client.NewSession()
	if err != nil {
		return ErrUnreached
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(body)
	done := make(chan error, 1)

	sum := sha256.Sum256(body)
	go func() {
		done <- session.Run(uploadCommand(remote, hex.EncodeToString(sum[:])))
	}()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return ctx.Err()
	case err = <-done:
		if err != nil {
			return ErrUnreached
		}
		return nil
	}
}

func uploadCommand(remote, sum string) string {
	next := shellQuote(remote + ".new")
	return "cat > " + next + " && printf '%s  %s\\n' " + shellQuote(sum) + " " + next + " | sha256sum -c --status && chmod 0700 " + next + " && { [ ! -e " + shellQuote(remote) + " ] || ln -f " + shellQuote(remote) + " " + shellQuote(remote+".prev") + "; } && mv -f " + next + " " + shellQuote(remote) + " || { rm -f " + next + "; exit 1; }"
}

func restoreCommand(remote string) string {
	return "[ -e " + shellQuote(remote+".prev") + " ] && mv -f " + shellQuote(remote+".prev") + " " + shellQuote(remote) + " && systemctl restart apadana-agent"
}

func runRemote(ctx context.Context, client *ssh.Client, command, token, certPin, secret string) error {
	return runRemoteInput(ctx, client, command, token, certPin, secret, nil)
}

func runRemoteInput(ctx context.Context, client *ssh.Client, command, token, certPin, secret string, input io.Reader) error {
	session, err := client.NewSession()
	if err != nil {
		return ErrUnreached
	}
	defer session.Close()
	var output bytes.Buffer
	if certPin != "" {
		command = "export APADANA_PANEL_PIN=" + shellQuote(certPin) + "; " + command
	}
	if token != "" {
		command = "export APADANA_ENROLL_TOKEN=" + shellQuote(token) + "; " + command
	}
	command += " 2>&1"
	session.Stdin = input
	session.Stdout = &output
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return ctx.Err()
	case err = <-done:
		if err != nil {
			failure := remoteFailure(output.String(), token, certPin, secret)
			var exit *ssh.ExitError
			if errors.As(err, &exit) && failure == ErrUnreached {
				return fmt.Errorf("%w: exit %d", ErrUnreached, exit.ExitStatus())
			}
			return failure
		}
		return nil
	}
}

func remoteFailure(text, token, certPin, secret string) error {
	if token != "" {
		text = strings.ReplaceAll(text, token, "")
	}
	if certPin != "" {
		text = strings.ReplaceAll(text, certPin, "")
	}
	if secret != "" {
		text = strings.ReplaceAll(text, secret, "")
	}
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || secretLine(line) || len(line) > 180 {
			continue
		}
		return fmt.Errorf("%w: %s", ErrUnreached, line)
	}
	return ErrUnreached
}
