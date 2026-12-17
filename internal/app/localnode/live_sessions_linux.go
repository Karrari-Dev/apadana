//go:build linux

package localnode

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/ovpnservice"
	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

var wgHoldMu sync.Mutex
var wgHoldRows []sessionview.Row
var wgSeatMeters map[string]seatMeter
var wgKeys = map[string]string{}

func superviseLiveDirectory(ctx context.Context, iface string, uid, gid uint32, journal string) {
	if ctx == nil || uid == 0 || gid == 0 {
		return
	}
	applied := loadAppliedStops(journal)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		refreshLiveDirectory(ctx, iface, uid, gid, journal, applied)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func refreshLiveDirectory(ctx context.Context, iface string, uid, gid uint32, journal string, applied map[string]bool) {
	noteSuppressed(applyStops(ctx, iface, uid, gid, journal, applied))
	ensureSessionDirectory(gid)
	rows := publishable(collectLive(ctx))
	_ = sessionview.Publish(sessionview.LivePath, []byte(sessionview.Format(rows)))
}

func ensureSessionDirectory(gid uint32) {
	dir := filepath.Dir(sessionview.LivePath)
	if err := os.MkdirAll(dir, 0751); err != nil {
		return
	}
	if gid != 0 {
		_ = os.Chown(dir, 0, int(gid))
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok && gid != 0 && stat.Gid == gid {
		_ = os.Chmod(dir, 02750)
		return
	}
	_ = os.Chmod(dir, 0751)
}

func applyStops(ctx context.Context, iface string, uid, gid uint32, journal string, applied map[string]bool) [][2]string {
	if applied == nil {
		applied = map[string]bool{}
	}
	body, consumed, err := takeStops(ctx, uid, gid, filepath.Join(sessionview.Directory, "stop"))
	if err != nil {
		return nil
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if len(applied) > 0 {
			for key := range applied {
				delete(applied, key)
			}
			saveAppliedStops(journal, applied)
		}
		return nil
	}
	var failed []string
	var stopped [][2]string
	changed := false
	for _, line := range strings.Split(string(body), "\n") {
		key, ok := stopLineKey(line)
		if !ok {
			continue
		}
		if applied[key] {
			continue
		}
		fields := strings.Fields(key)
		if !stopLive(ctx, iface, uid, gid, fields[0], fields[1]) {
			failed = append(failed, key)
			continue
		}
		applied[key] = true
		changed = true
		stopped = append(stopped, [2]string{fields[0], fields[1]})
	}
	before := len(applied)
	pruneAppliedStops(applied, string(body))
	if changed || len(applied) != before {
		saveAppliedStops(journal, applied)
	}
	if consumed {
		for _, line := range failed {
			fields := strings.Fields(line)
			if len(fields) == 3 {
				_ = sessionview.AppendStop(sessionview.Directory, fields[0], fields[1])
			}
		}
		return stopped
	}
	rest := ""
	if len(failed) > 0 {
		rest = strings.Join(failed, "\n") + "\n"
	}
	_ = writePanelFile(ctx, uid, gid, filepath.Join(sessionview.Directory, "stop"), []byte(rest))
	return stopped
}

func takeStops(ctx context.Context, uid, gid uint32, path string) ([]byte, bool, error) {
	if ctx == nil || uid == 0 || gid == 0 || !panelFile(path) {
		return nil, false, os.ErrInvalid
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(short, "/usr/bin/flock", "-x", path, "/bin/sh", "-c", `cat -- "$1"; : > "$1"`, "takestop", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	out, err := cmd.Output()
	if err == nil && len(out) <= 64<<20 {
		return out, true, nil
	}
	body, readErr := readPanelFile(ctx, uid, gid, path)
	return body, false, readErr
}

func stopLive(ctx context.Context, iface string, uid, gid uint32, protocol, id string) bool {
	switch protocol {
	case "openvpn":
		session := ovpnservice.Attached()
		killer, ok := session.(interface {
			DisconnectClient(string) error
		})
		return ok && killer != nil && killer.DisconnectClient(id) == nil
	case "anyconnect":
		if _, err := strconv.Atoi(id); err != nil {
			return false
		}
		out, err := exec.CommandContext(ctx, "occtl", "-n", "-s", "/var/lib/apadana/ocserv/occtl.sock", "disconnect", "id", id).CombinedOutput()
		return err == nil || bytes.Contains(out, []byte("not found"))
	case "l2tp_ipsec":
		pid, err := strconv.Atoi(id)
		if err != nil || pid < 2 {
			return false
		}
		return l2tp.TerminateCall(pid) == nil
	case "wireguard":
		key := wireGuardKey(id)
		if key == "" {
			key = wireGuardKeyFromPeers(ctx, uid, gid, id)
		}
		if key == "" {
			return false
		}
		if !wireIface(iface) {
			return true
		}
		_ = exec.CommandContext(ctx, "/usr/bin/wg", "set", iface, "peer", key, "remove").Run()
		return true
	default:
		return false
	}
}

func collectLive(ctx context.Context) []sessionview.Row {
	var rows []sessionview.Row
	if listed, err := listSupervisedOpenVPN(ctx); err == nil {
		for _, row := range listed {
			rows = append(rows, sessionview.Row{Protocol: "openvpn", ID: row.ClientID, Subject: row.Name, IP: row.RealHost, Up: row.Upload, Down: row.Download, Connected: row.Connected})
		}
	}
	if cisco, ok := ciscoSessions(ctx); ok {
		rows = append(rows, cisco...)
	} else {
		rows = append(rows, liveFiles("/var/lib/apadana/ocserv/live", "anyconnect")...)
	}
	for _, row := range liveFiles("/var/lib/apadana/l2tp/live", "l2tp_ipsec") {
		call, ok := l2tp.RecordedCall(row.Subject, row.ID)
		if !ok {
			l2tp.ClearExitedLiveMarker(row.Subject, row.ID)
			continue
		}
		row.IP, row.Up, row.Down = call.Peer, call.Received, call.Sent
		rows = append(rows, row)
	}
	wgHoldMu.Lock()
	rows = append(rows, wgHoldRows...)
	wgHoldMu.Unlock()
	return rows
}

func ciscoSessions(ctx context.Context) ([]sessionview.Row, bool) {
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(short, "occtl", "-j", "-s", "/var/lib/apadana/ocserv/occtl.sock", "show", "users")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	rows, ok := parseCiscoSessions(out, time.Local)
	stampCiscoSessions(rows, "/var/lib/apadana/ocserv/live")
	return rows, ok
}

func parseCiscoSessions(body []byte, loc *time.Location) ([]sessionview.Row, bool) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, true
	}
	var raw []map[string]any
	if json.Unmarshal(body, &raw) != nil {
		return nil, false
	}
	var rows []sessionview.Row
	seen := map[string]bool{}
	for _, entry := range raw {
		name, _ := entry["Username"].(string)
		name = strings.TrimSpace(name)
		if !command.ValidLoginName(name) {
			continue
		}
		id := ciscoField(entry["ID"])
		if n, err := strconv.ParseInt(id, 10, 64); err != nil || n < 1 || strconv.FormatInt(n, 10) != id || seen[id] {
			continue
		}
		seen[id] = true
		ip, _ := entry["IPv4"].(string)
		row := sessionview.Row{Protocol: "anyconnect", ID: id, Subject: name, IP: strings.TrimSpace(ip)}
		if rx, err := strconv.ParseInt(ciscoField(entry["RX"]), 10, 64); err == nil && rx >= 0 {
			row.Up = rx
		}
		if tx, err := strconv.ParseInt(ciscoField(entry["TX"]), 10, 64); err == nil && tx >= 0 {
			row.Down = tx
		}
		if epoch, err := strconv.ParseInt(ciscoField(entry["raw_connected_at"]), 10, 64); err == nil && epoch > 0 && epoch < 1<<40 {
			row.Connected = epoch
		} else if at, _ := entry["Connected at"].(string); at != "" {
			if when, err := time.ParseInLocation("2006-01-02 15:04", strings.TrimSpace(at), loc); err == nil {
				row.Connected = when.Unix()
			}
		}
		rows = append(rows, row)
	}
	return rows, true
}

// The connect hook records the time with second precision even on ocserv
// versions that report only a formatted minute.
func stampCiscoSessions(rows []sessionview.Row, root string) {
	for i := range rows {
		row := &rows[i]
		if info, err := os.Lstat(filepath.Join(root, row.Subject, row.ID)); err == nil && info.Mode().IsRegular() {
			row.Connected = info.ModTime().Unix()
		}
	}
}

func ciscoField(value any) string {
	switch item := value.(type) {
	case float64:
		if item != float64(int64(item)) {
			return ""
		}
		return strconv.FormatInt(int64(item), 10)
	case string:
		return strings.TrimSpace(item)
	default:
		return ""
	}
}

func liveFiles(root, protocol string) []sessionview.Row {
	users, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var rows []sessionview.Row
	for _, user := range users {
		if !user.IsDir() || !command.ValidLoginName(user.Name()) {
			continue
		}
		files, readErr := os.ReadDir(filepath.Join(root, user.Name()))
		if readErr != nil {
			continue
		}
		for _, file := range files {
			if file.IsDir() {
				continue
			}
			info, infoErr := file.Info()
			connected := int64(0)
			if infoErr == nil {
				connected = info.ModTime().Unix()
			}
			rows = append(rows, sessionview.Row{Protocol: protocol, ID: file.Name(), Subject: user.Name(), Connected: connected})
		}
	}
	return rows
}

func rememberWireGuard(slots []sessioncount.Peer, dump string) {
	extra := parseDumpTraffic(dump)
	rows := make([]sessionview.Row, 0, len(slots))
	keys := map[string]string{}
	for _, peer := range slots {
		item := extra[peer.Key]
		id := sessionview.WireGuardID(peer.Key)
		keys[id] = peer.Key
		rows = append(rows, sessionview.Row{
			Protocol: "wireguard", ID: id, Subject: peer.User,
			IP: item.ip, Up: peer.RX, Down: item.tx, Connected: peer.Handshake,
		})
	}
	wgHoldMu.Lock()
	rows, wgSeatMeters = meterSeats(time.Now().Unix(), rows, wgSeatMeters)
	wgHoldRows = rows
	wgKeys = keys
	wgHoldMu.Unlock()
}

func wireGuardKeyFromPeers(ctx context.Context, uid, gid uint32, id string) string {
	body, err := readPanelFile(ctx, uid, gid, filepath.Join(sessioncount.SessionDir, "peers"))
	if err != nil {
		return ""
	}
	for _, peer := range sessioncount.ParsePeers(string(body)) {
		if sessionview.WireGuardID(peer.Key) == id {
			wgHoldMu.Lock()
			wgKeys[id] = peer.Key
			wgHoldMu.Unlock()
			return peer.Key
		}
	}
	return ""
}

type dumpTraffic struct {
	ip string
	tx int64
}

func parseDumpTraffic(dump string) map[string]dumpTraffic {
	out := map[string]dumpTraffic{}
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		key, ok := sessioncount.CanonicalKey(fields[0])
		if !ok {
			continue
		}
		tx, err := strconv.ParseInt(fields[6], 10, 64)
		if err != nil || tx < 0 {
			tx = 0
		}
		out[key] = dumpTraffic{ip: endpointAddress(fields[2]), tx: tx}
	}
	return out
}

func endpointAddress(raw string) string {
	if raw == "" || raw == "(none)" || raw == "(empty)" || raw == "none" {
		return ""
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host).To4()
	if ip == nil || ip.String() != host {
		return ""
	}
	return host
}

func wireGuardKey(id string) string {
	wgHoldMu.Lock()
	defer wgHoldMu.Unlock()
	return wgKeys[id]
}

var suppressMu sync.Mutex
var suppressed = map[string]bool{}

func noteSuppressed(stopped [][2]string) {
	if len(stopped) == 0 {
		return
	}
	suppressMu.Lock()
	defer suppressMu.Unlock()
	for _, pair := range stopped {
		suppressed[pair[0]+" "+pair[1]] = true
	}
}

func publishable(rows []sessionview.Row) []sessionview.Row {
	suppressMu.Lock()
	defer suppressMu.Unlock()
	if len(suppressed) == 0 {
		return rows
	}
	present := map[string]bool{}
	for _, row := range rows {
		present[row.Protocol+" "+row.ID] = true
	}
	for key := range suppressed {
		protocol, _, ok := strings.Cut(key, " ")
		if !ok {
			delete(suppressed, key)
			continue
		}
		if protocol == "wireguard" {
			delete(suppressed, key)
			continue
		}
		if !present[key] {
			delete(suppressed, key)
		}
	}
	out := make([]sessionview.Row, 0, len(rows))
	for _, row := range rows {
		if suppressed[row.Protocol+" "+row.ID] {
			continue
		}
		out = append(out, row)
	}
	return out
}

func writePanelFile(ctx context.Context, uid, gid uint32, path string, body []byte) error {
	if ctx == nil || uid == 0 || gid == 0 || !panelFile(path) || len(body) > 64<<20 {
		return os.ErrInvalid
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(short, "/bin/sh", "-c", `umask 077; mkdir -p -- "$1"; cat > "$2"`, "panelwrite", filepath.Dir(path), path)
	cmd.Stdin = bytes.NewReader(body)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	return cmd.Run()
}
