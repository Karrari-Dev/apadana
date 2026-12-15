//go:build linux

package nodeagent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/hostmetrics"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

var wireReportSeats = sessioncount.NewTracker()

func collectReport(cfg Config) reportBody {
	host := hostmetrics.Collect()
	body := reportBody{
		Host: hostReport{
			CPU: host.CPUPercent, Memory: host.MemoryPercent, Disk: host.DiskPercent,
			Load: host.LoadAverage, Uptime: host.UptimeSeconds,
		},
		Live:    []liveReport{},
		Journal: map[string]journalReport{},
		Files:   map[string]string{},
	}
	units := []struct{ id, unit string }{
		{"wireguard", "apadana-node-wg"},
		{"openvpn", "apadana-node-openvpn"},
		{"anyconnect", "apadana-node-ocserv"},
		{"l2tp", "apadana-node-l2tp"},
		{"ipsec", "apadana-node-ipsec"},
	}
	for _, item := range units {
		if item.id == "ipsec" {
			if !cfg.selected("l2tp") {
				continue
			}
		} else if !cfg.selected(item.id) {
			continue
		}
		status := hostmetricsUnit(item.unit)
		body.Services = append(body.Services, unitReport{ID: item.id, Unit: item.unit, Status: status})
		body.Journal[item.id] = journalReport{Unit: item.unit, Lines: journalTail(item.unit)}
	}
	body.Files = protocolFiles(cfg)
	rows, reliable, ok := collectLive(cfg)
	if ok {
		body.Live = rows
		body.Reliable = reliable
	}
	return body
}

func collectLive(cfg Config) ([]liveReport, []string, bool) {
	return collectLiveWith(cfg, nil)
}

func collectLiveWith(_ Config, reads *toolReads) ([]liveReport, []string, bool) {
	var rows []liveReport
	var reliable []string
	if live, ok := readOpenVPNLive(); ok {
		rows = append(rows, live...)
		reliable = append(reliable, "openvpn")
	}
	if live, ok := readWireGuardLive(reads); ok {
		rows = append(rows, live...)
		reliable = append(reliable, "wireguard")
	}
	if live, ok := readCiscoLive(reads); ok {
		rows = append(rows, live...)
		reliable = append(reliable, "anyconnect")
	}
	if live, ok := readL2TPLive(); ok {
		rows = append(rows, live...)
		reliable = append(reliable, "l2tp")
	}
	if rows == nil {
		rows = []liveReport{}
	}
	if reliable == nil {
		reliable = []string{}
	}
	return rows, reliable, true
}

func readOpenVPNLive() ([]liveReport, bool) {
	body, err := readOpenVPNStatus()
	if err != nil {
		return nil, os.IsNotExist(err)
	}
	if !strings.Contains(string(body), "HEADER,CLIENT_LIST") {
		return nil, false
	}
	return openVPNLive(string(body)), true
}

func readWireGuardLive(reads *toolReads) ([]liveReport, bool) {
	if _, err := exec.LookPath("wg"); err != nil {
		return nil, false
	}
	rows := liveWireGuard(reads)
	if _, err := reads.output(context.Background(), "wg", "show", "apnode0", "dump"); err != nil {
		return nil, false
	}
	return rows, true
}

func readCiscoLive(reads *toolReads) ([]liveReport, bool) {
	out, err := reads.output(context.Background(), "occtl", "-n", "-s", ciscoControlSocket(), "--json", "show", "users")
	if err != nil {
		if _, dirErr := os.Stat(filepath.Join(stateDir, "ocserv", "live")); dirErr != nil {
			return nil, os.IsNotExist(dirErr)
		}
		return liveFiles("anyconnect", filepath.Join(stateDir, "ocserv", "live")), true
	}
	rows, _, ok := ciscoLive(string(out))
	if !ok {
		return liveFiles("anyconnect", filepath.Join(stateDir, "ocserv", "live")), true
	}
	return seatedCisco(rows, filepath.Join(stateDir, "ocserv", "live")), true
}

func seatedCisco(rows []liveReport, root string) []liveReport {
	var out []liveReport
	for _, row := range rows {
		if !command.ValidLoginName(row.Username) {
			continue
		}
		info, err := os.Stat(filepath.Join(root, row.Username, row.SessionID))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		row.Connected = info.ModTime().Unix()
		out = append(out, row)
	}
	return out
}

func readL2TPLive() ([]liveReport, bool) {
	root := filepath.Join(stateDir, "l2tp", "live")
	if _, err := os.Stat(root); err != nil {
		return nil, os.IsNotExist(err)
	}
	rows := liveFiles("l2tp", root)
	for i := range rows {
		dev, rx, tx, ok := l2tpDeviceCounters(filepath.Join(root, rows[i].Username, rows[i].SessionID))
		if !ok {
			continue
		}
		rows[i].RX, rows[i].TX = wgDirections(rx, tx)
		if dev != "" {
			rows[i].Device = dev
			rows[i].ClientIP = l2tp.PeerAddress(dev)
		}
	}
	return rows, true
}

func hostmetricsUnit(unit string) string {
	out, err := runRead(context.Background(), "systemctl", "is-active", unit)
	if errors.Is(err, errReadTimeout) {
		return "unknown"
	}
	status := strings.TrimSpace(string(out))
	switch status {
	case "active", "inactive", "failed", "activating", "deactivating":
		return status
	default:
		if err != nil {
			return "inactive"
		}
		return "unknown"
	}
}

func journalTail(unit string) []string {
	out, err := runRead(context.Background(), "journalctl", "-u", unit, "-n", "200", "--no-pager", "-o", "short-iso", "-q")
	if err != nil && len(out) == 0 {
		return []string{}
	}
	lines := []string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.Contains(line, "BEGIN ") || strings.Contains(line, "PrivateKey = ") {
			continue
		}
		if len(line) > 2000 {
			line = line[:2000]
		}
		lines = append(lines, line)
	}
	total := 0
	start := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		total += len(lines[i]) + 1
		start = i
		if total > 30000 || len(lines)-i >= 200 {
			break
		}
	}
	lines = lines[start:]
	if lines == nil {
		return []string{}
	}
	return lines
}

func protocolFiles(cfg Config) map[string]string {
	files := map[string]string{}
	add := func(id, path string, selected bool) {
		if !selected {
			return
		}
		text := protocolText(path)
		if text != "" {
			files[id] = text
		}
	}
	add("openvpn", "/var/lib/apadana/node/openvpn/server.conf", cfg.selected("openvpn"))
	if cfg.selected("wireguard") {
		text := protocolText("/var/lib/apadana/node/wireguard.conf")
		if text == "" {
			text = protocolText("/var/lib/apadana/node/wg-up.sh")
		}
		if text != "" {
			files["wireguard"] = text
		}
	}
	add("anyconnect", "/var/lib/apadana/node/ocserv/ocserv.conf", cfg.selected("anyconnect"))
	add("l2tp", "/var/lib/apadana/node/l2tp/xl2tpd.conf", cfg.selected("l2tp"))
	add("l2tp-ipsec", nodeIPsecConfPath, cfg.selected("l2tp"))
	return files
}

func protocolText(path string) string {
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 || len(body) > 512000 || !utf8.Valid(body) {
		return ""
	}
	return string(body)
}

func liveWireGuard(reads *toolReads) []liveReport {
	peers, err := loadPeers()
	if err != nil || len(peers) == 0 {
		return nil
	}
	byKey := map[string]wirePeer{}
	for _, peer := range peers {
		_, key, ok := wireGuardSessionID(peer.Public)
		if !ok {
			continue
		}
		byKey[key] = peer
	}
	out, err := reads.output(context.Background(), "wg", "show", "apnode0", "dump")
	if err != nil {
		return nil
	}
	now := time.Now()
	var counted []sessioncount.Peer
	type wireLive struct {
		sessionID string
		user      string
		endpoint  string
		rx        int64
		tx        int64
		present   bool
	}
	var meta []wireLive
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		sessionID, key, ok := wireGuardSessionID(fields[0])
		if !ok {
			continue
		}
		peer, known := byKey[key]
		if !known || seen[sessionID] {
			continue
		}
		if cap, _ := nodeCap(peer.User); cap > 0 && !wireGuardSeated(key) {
			continue
		}
		seen[sessionID] = true
		handshake, _ := strconv.ParseInt(fields[4], 10, 64)
		endpoint := ""
		present := false
		if len(fields) > 2 && fields[2] != "(none)" {
			endpoint = hostOnly(fields[2])
			present = endpoint != ""
		}
		rx, _ := strconv.ParseInt(fields[5], 10, 64)
		tx, _ := strconv.ParseInt(fields[6], 10, 64)
		if rx < 0 {
			rx = 0
		}
		if tx < 0 {
			tx = 0
		}
		counted = append(counted, sessioncount.Peer{Key: key, User: peer.User, Handshake: handshake, RX: rx, HaveRX: true, Endpoint: present})
		meta = append(meta, wireLive{sessionID: sessionID, user: peer.User, endpoint: endpoint, rx: rx, tx: tx, present: present})
	}
	seated := wireReportSeats.Seat(counted, now)
	var rows []liveReport
	unix := now.Unix()
	for i, peer := range seated {
		if peer.Handshake == 0 {
			_ = wireGuardStopped(peer.Key, 0, meta[i].present, unix)
			continue
		}
		if wireGuardStopped(peer.Key, peer.Handshake, meta[i].present, unix) {
			continue
		}
		item := meta[i]
		rows = append(rows, liveReport{Protocol: "wireguard", SessionID: item.sessionID, Username: item.user, ClientIP: item.endpoint, Connected: peer.Handshake, RX: item.rx, TX: item.tx})
	}
	return rows
}

func liveFiles(protocol, root string) []liveReport {
	users, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var rows []liveReport
	for _, user := range users {
		if !user.IsDir() {
			continue
		}
		slots, err := os.ReadDir(root + "/" + user.Name())
		if err != nil {
			continue
		}
		for _, slot := range slots {
			if slot.IsDir() || strings.Contains(slot.Name(), ":") {
				continue
			}
			info, err := slot.Info()
			connected := time.Now().Unix()
			if err == nil {
				connected = info.ModTime().Unix()
			}
			if protocol == "l2tp" {
				pid, err := strconv.Atoi(slot.Name())
				if err != nil || syscall.Kill(pid, 0) != nil {
					continue
				}
			}
			rows = append(rows, liveReport{Protocol: protocol, SessionID: slot.Name(), Username: user.Name(), Connected: connected})
		}
	}
	return rows
}
