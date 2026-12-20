//go:build linux

package nodeagent

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func init() {
	dropHeld = func(ctx context.Context) {
		for _, name := range heldUserNames() {
			_ = killAccount(ctx, name)
		}
	}
}

func applyCommand(ctx context.Context, cfg *Config, command agentCommand) error {
	switch command.Kind {
	case "disconnect":
		var body struct {
			Protocol  string `json:"protocol"`
			SessionID string `json:"session_id"`
			Username  string `json:"username"`
		}
		if json.Unmarshal(command.Payload, &body) != nil {
			return errString("node command failed")
		}
		return killSession(ctx, body.Protocol, body.Username, body.SessionID)
	case "drop":
		var body struct {
			Username   string `json:"username"`
			ResourceID string `json:"resource_id"`
		}
		if json.Unmarshal(command.Payload, &body) != nil || body.Username == "" {
			return errString("node command failed")
		}
		return dropUser(ctx, cfg, body.Username, body.ResourceID)
	case "account":
		var account desiredAccount
		if json.Unmarshal(command.Payload, &account) != nil || account.Username == "" {
			return errString("node command failed")
		}
		return applyOneAccount(ctx, cfg, account)
	case "restart":
		var body struct {
			Protocol string `json:"protocol"`
		}
		if json.Unmarshal(command.Payload, &body) != nil {
			return errString("node command failed")
		}
		return restartUnit(ctx, unitFor(body.Protocol))
	case "listen":
		var body struct {
			Address string `json:"address"`
			PSK     string `json:"psk"`
		}
		_ = json.Unmarshal(command.Payload, &body)
		if strings.TrimSpace(body.PSK) != "" {
			cfg.L2TPPSK = strings.TrimSpace(body.PSK)
		}
		return reconcile(ctx, *cfg, body.Address)
	case "rekey":
		var body struct {
			Username string `json:"username"`
		}
		if json.Unmarshal(command.Payload, &body) != nil || body.Username == "" {
			return errString("node command failed")
		}
		return rotateWireGuard(ctx, cfg, body.Username)
	case "psk":
		var body struct {
			PSK string `json:"psk"`
		}
		if json.Unmarshal(command.Payload, &body) != nil || strings.TrimSpace(body.PSK) == "" {
			return errString("node command failed")
		}
		cfg.L2TPPSK = strings.TrimSpace(body.PSK)
		return applyPSK(
			func() error { return writeL2TP(*cfg) },
			func() error { return reloadIPsecSecrets(ctx) },
			func() error { return publishL2TPRotation(ctx, *cfg, nodeAddress) },
		)
	default:
		return nil
	}
}

func unitFor(protocol string) string {
	switch protocol {
	case "wireguard":
		return "apadana-node-wg"
	case "openvpn":
		return "apadana-node-openvpn"
	case "anyconnect":
		return "apadana-node-ocserv"
	case "l2tp", "l2tp_ipsec":
		return "apadana-node-l2tp"
	default:
		return ""
	}
}

func syncHeld(ctx context.Context, cfg *Config) error {
	heldLock.Lock()
	ready := accountsReady
	list := make([]desiredAccount, 0, len(heldLive))
	for _, item := range heldLive {
		list = append(list, item)
	}
	heldLock.Unlock()
	if !ready {
		return nil
	}
	return syncAccounts(ctx, *cfg, list, nodeAddress)
}

func applyOneAccount(ctx context.Context, cfg *Config, account desiredAccount) error {
	heldLock.Lock()
	if heldLive == nil {
		heldLive = map[string]desiredAccount{}
	}
	if !accountsReady {
		heldLock.Unlock()
		return errString("node command waiting")
	}
	heldLive[account.Username] = account
	list := make([]desiredAccount, 0, len(heldLive))
	for _, item := range heldLive {
		if item.ExpiryUnix > 0 && time.Now().Unix() >= item.ExpiryUnix {
			item.Open = false
		}
		list = append(list, item)
	}
	heldLock.Unlock()
	return syncAccount(ctx, *cfg, list, nodeAddress, account.Username)
}

func dropUser(ctx context.Context, cfg *Config, username, resourceID string) error {
	heldLock.Lock()
	if current, ok := heldLive[username]; ok && resourceID != "" && current.ResourceID != "" && current.ResourceID != resourceID {
		heldLock.Unlock()
		return nil
	}
	if heldLive != nil {
		delete(heldLive, username)
	}
	list := make([]desiredAccount, 0, len(heldLive))
	for _, item := range heldLive {
		list = append(list, item)
	}
	ready := accountsReady
	heldLock.Unlock()
	err := killAccount(ctx, username)
	if !ready {
		if err != nil {
			return err
		}
		return errString("node command waiting")
	}
	if syncErr := syncAccount(ctx, *cfg, list, nodeAddress, username); syncErr != nil {
		return syncErr
	}
	if err != nil {
		return err
	}
	return pruneInstalledProtocolUsage()
}

func closeExpired(ctx context.Context, cfg *Config) {
	if panelContactLost() {
		return
	}
	heldLock.Lock()
	changed := false
	for name, item := range heldLive {
		if item.Open && item.ExpiryUnix > 0 && time.Now().Unix() >= item.ExpiryUnix {
			item.Open = false
			heldLive[name] = item
			changed = true
		}
	}
	list := make([]desiredAccount, 0, len(heldLive))
	for _, item := range heldLive {
		list = append(list, item)
	}
	ready := accountsReady
	heldLock.Unlock()
	if !changed || !ready {
		return
	}
	for _, item := range list {
		if !item.Open {
			_ = killAccount(ctx, item.Username)
		}
	}
	_ = syncAccounts(ctx, *cfg, list, nodeAddress)
}

func killAccount(ctx context.Context, username string) error {
	var first error
	for _, err := range []error{
		killSession(ctx, "openvpn", username, ""),
		killSession(ctx, "anyconnect", username, ""),
		killSession(ctx, "l2tp", username, ""),
		killSession(ctx, "wireguard", username, ""),
	} {
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

type killView struct {
	cisco   map[string]bool
	ciscoOK bool
}

func newKillView(ctx context.Context, reads *toolReads) *killView {
	_ = absorbUsageWith(reads)
	view := &killView{cisco: map[string]bool{}}
	out, err := reads.output(ctx, "occtl", "-n", "-s", ciscoControlSocket(), "--json", "show", "users")
	if err != nil {
		return view
	}
	rows, _, ok := ciscoLive(string(out))
	if !ok {
		return view
	}
	for _, row := range rows {
		view.cisco[row.Username] = true
	}
	view.ciscoOK = true
	return view
}

func (v *killView) kill(ctx context.Context, protocol, username string) error {
	switch protocol {
	case "openvpn":
		return killOpenVPN(ctx, username, "")
	case "anyconnect":
		if v.ciscoOK && !v.cisco[username] && username != "" && !strings.Contains(username, "/") && !strings.Contains(username, "..") {
			clearCiscoLive(username)
			return nil
		}
		return killCisco(ctx, username, "")
	case "l2tp":
		return killL2TP(username, "")
	case "wireguard":
		return killWireGuard(ctx, username, "")
	default:
		return nil
	}
}

func (v *killView) killAccount(ctx context.Context, username string) error {
	var first error
	for _, protocol := range []string{"openvpn", "anyconnect", "l2tp", "wireguard"} {
		if err := v.kill(ctx, protocol, username); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func killSession(ctx context.Context, protocol, username, id string) error {
	_ = absorbUsage()
	switch protocol {
	case "openvpn":
		return killOpenVPN(ctx, username, id)
	case "anyconnect":
		return killCisco(ctx, username, id)
	case "l2tp", "l2tp_ipsec":
		return killL2TP(username, id)
	case "wireguard":
		return killWireGuard(ctx, username, id)
	default:
		return nil
	}
}

func killOpenVPN(ctx context.Context, username, id string) error {
	targets := []struct {
		status, sock string
		optional     bool
	}{
		{filepath.Join(stateDir, "openvpn", "status.log"), filepath.Join(stateDir, "openvpn", "mgmt"), false},
		{filepath.Join(stateDir, "openvpn", "status-tcp.log"), filepath.Join(stateDir, "openvpn", "mgmt-tcp"), true},
	}
	anyOK := false
	for _, target := range targets {
		if target.optional {
			if _, statErr := os.Stat(target.sock); statErr != nil {
				continue
			}
		}
		body, _ := os.ReadFile(target.status)
		line, ok := openVPNKillLine(string(body), id, username)
		if !ok {
			continue
		}
		sent, dialed := managementLineAt(target.sock, line)
		if sent || (dialed && strings.HasPrefix(line, "kill ")) {
			markOpenVPNGone(ctx, openVPNKilled(string(body), id, username))
			anyOK = true
			if id != "" {
				return nil
			}
		}
	}
	if anyOK {
		return nil
	}
	return errString("node command failed")
}

func markOpenVPNGone(ctx context.Context, killed []killedOpenVPN) {
	if len(killed) == 0 {
		return
	}
	dir := filepath.Join(stateDir, "openvpn", "gone")
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	for _, item := range killed {
		_ = os.WriteFile(filepath.Join(dir, item.Token), []byte(item.Since+"\n"), 0600)
	}
	for _, item := range killed {
		short, cancel := context.WithTimeout(ctx, 4*time.Second)
		ReleaseSeat(short, item.Username, "openvpn", item.Token)
		cancel()
	}
}

func managementLine(line string) (bool, bool) {
	return managementLineAt(filepath.Join(stateDir, "openvpn", "mgmt"), line)
}

func managementLineAt(sock, line string) (bool, bool) {
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return false, false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	banner := make([]byte, 4096)
	_, _ = conn.Read(banner)
	if conn.SetDeadline(time.Now().Add(3*time.Second)) != nil {
		return false, true
	}
	if _, err = conn.Write([]byte(line)); err != nil {
		return false, true
	}
	reader := bufio.NewReader(conn)
	for {
		text, readErr := reader.ReadString('\n')
		trim := strings.TrimSpace(text)
		if strings.HasPrefix(trim, "SUCCESS") {
			return true, true
		}
		if strings.HasPrefix(trim, "ERROR") || trim == "END" || readErr != nil {
			return false, true
		}
	}
}

func ciscoControlSocket() string {
	return filepath.Join(stateDir, "ocserv", "occtl.sock")
}

func killCisco(ctx context.Context, username, id string) error {
	ciscoWrites.Add(1)
	socket := ciscoControlSocket()
	if id != "" {
		if !decimalSessionID(id) {
			return nil
		}
		out, err := exec.CommandContext(ctx, "occtl", "-s", socket, "disconnect", "id", id).CombinedOutput()
		if ciscoIDListed(ctx, socket, id) || !ciscoDisconnectDone(err == nil, string(out), false) {
			if err != nil {
				return err
			}
			return errString("node command failed")
		}
		if username != "" && !strings.Contains(username, "/") {
			_ = os.Remove(filepath.Join(stateDir, "ocserv", "live", username, id))
		}
		return nil
	}
	if username == "" || strings.Contains(username, "/") || strings.Contains(username, "..") {
		return nil
	}
	out, err := exec.CommandContext(ctx, "occtl", "-s", socket, "disconnect", "user", username).CombinedOutput()
	if !ciscoDisconnectDone(err == nil, string(out), ciscoNameListed(ctx, socket, username)) {
		return err
	}
	clearCiscoLive(username)
	return nil
}

func ciscoNameListed(ctx context.Context, socket, username string) bool {
	out, err := exec.CommandContext(ctx, "occtl", "-s", socket, "show", "users").CombinedOutput()
	if err != nil {
		return true
	}
	for _, field := range strings.Fields(string(out)) {
		if field == username {
			return true
		}
	}
	return false
}

func clearCiscoLive(username string) {
	if username == "" || strings.Contains(username, "/") || strings.Contains(username, "..") {
		return
	}
	dir := filepath.Join(stateDir, "ocserv", "live", username)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		_ = os.Remove(filepath.Join(dir, entry.Name()))
	}
}

func ciscoIDListed(ctx context.Context, socket, id string) bool {
	out, err := exec.CommandContext(ctx, "occtl", "-s", socket, "show", "users").CombinedOutput()
	if err != nil {
		return true
	}
	for _, field := range strings.Fields(string(out)) {
		if field == id {
			return true
		}
	}
	return false
}

func killL2TP(username, id string) error {
	dir := filepath.Join(stateDir, "l2tp", "live", username)
	if id != "" {
		pid, err := strconv.Atoi(id)
		if err != nil {
			return nil
		}
		return endL2TPCall(filepath.Join(dir, id), pid)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var failed error
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if err = endL2TPCall(filepath.Join(dir, entry.Name()), pid); err != nil {
			failed = err
		}
	}
	return failed
}

var l2tpExitWait = 5 * time.Second

func endL2TPCall(slot string, pid int) error {
	if pid < 2 {
		return nil
	}
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		_ = os.Remove(slot)
		return nil
	}
	if strings.TrimSpace(string(comm)) != "pppd" {
		return errString("node command failed")
	}
	if err = syscall.Kill(pid, syscall.SIGTERM); err != nil {
		if err == syscall.ESRCH {
			_ = os.Remove(slot)
			return nil
		}
		return err
	}
	deadline := time.Now().Add(l2tpExitWait)
	for time.Now().Before(deadline) {
		if !processRunning(pid) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errString("node command failed")
}

func processRunning(pid int) bool {
	body, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	text := string(body)
	end := strings.LastIndexByte(text, ')')
	if end < 0 || end+2 >= len(text) {
		return false
	}
	return text[end+2] != 'Z' && text[end+2] != 'X'
}

func killWireGuard(ctx context.Context, username, id string) error {
	peers, err := loadPeers()
	if err != nil {
		return err
	}
	wireSeat.Lock()
	defer wireSeat.Unlock()
	for _, peer := range peers {
		sessionID, key, ok := wireGuardSessionID(peer.Public)
		if !ok {
			continue
		}
		if id != "" && id != sessionID && id != key && id != peer.Public {
			continue
		}
		if id == "" && peer.User != username {
			continue
		}
		noteWirePeerGone(key)
		_ = exec.CommandContext(ctx, "wg", "set", "apnode0", "peer", key, "remove").Run()
	}
	return nil
}
