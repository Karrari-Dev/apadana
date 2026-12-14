package nodeagent

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

func openVPNLive(body string) []liveReport {
	columns := map[string]int{}
	seenHeader := false
	seen := map[string]bool{}
	var rows []liveReport
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatusLine(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = clientListColumns(fields)
			seenHeader = columns != nil
			continue
		}
		if !seenHeader || fields[0] != "CLIENT_LIST" {
			continue
		}
		row, ok := openVPNRow(fields, columns)
		if !ok || seen[row.SessionID] {
			continue
		}
		seen[row.SessionID] = true
		rows = append(rows, row)
	}
	return rows
}

func clientListColumns(fields []string) map[string]int {
	columns := make(map[string]int, len(fields)-2)
	for i, name := range fields[2:] {
		if name == "" {
			return nil
		}
		if _, exists := columns[name]; exists {
			return nil
		}
		columns[name] = i
	}
	for _, name := range []string{"Common Name", "Real Address", "Bytes Received", "Bytes Sent", "Connected Since (time_t)", "Client ID"} {
		if _, ok := columns[name]; !ok {
			return nil
		}
	}
	return columns
}

func openVPNRow(fields []string, columns map[string]int) (liveReport, bool) {
	name := statusColumn(fields, columns, "Common Name")
	if name == "UNDEF" || !command.ValidLoginName(name) {
		return liveReport{}, false
	}
	host, port, err := net.SplitHostPort(statusColumn(fields, columns, "Real Address"))
	if err != nil || port == "" || net.ParseIP(host) == nil {
		return liveReport{}, false
	}
	id, ok := openVPNSeatToken(statusColumn(fields, columns, "Virtual Address"))
	if !ok {
		return liveReport{}, false
	}
	rx, ok := statusCounter(statusColumn(fields, columns, "Bytes Received"))
	if !ok {
		return liveReport{}, false
	}
	tx, txOK := statusCounter(statusColumn(fields, columns, "Bytes Sent"))
	if !txOK {
		return liveReport{}, false
	}
	when, whenOK := statusCounter(statusColumn(fields, columns, "Connected Since (time_t)"))
	if !whenOK || when < 1 || when > 253402300799 {
		return liveReport{}, false
	}
	return liveReport{
		Protocol: "openvpn", SessionID: id, Username: name, ClientIP: host,
		Connected: when, RX: rx, TX: tx,
	}, true
}

func statusColumn(fields []string, columns map[string]int, name string) string {
	at, ok := columns[name]
	if !ok || at < 0 || 1+at >= len(fields) {
		return ""
	}
	return fields[1+at]
}

func splitStatusLine(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" || line == "END" || strings.HasPrefix(line, ">") {
		return nil
	}
	fields := strings.Split(line, ",")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	return fields
}

func statusCounter(field string) (int64, bool) {
	if field == "" || field[0] == '+' || field[0] == '-' {
		return 0, false
	}
	value, err := strconv.ParseInt(field, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != field {
		return 0, false
	}
	return value, true
}

func openVPNTunnelIPs(body string) (map[string][]string, bool) {
	columns := map[string]int{}
	seenHeader := false
	out := map[string][]string{}
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatusLine(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = clientListColumns(fields)
			if _, ok := columns["Virtual Address"]; !ok {
				columns = nil
			}
			seenHeader = columns != nil
			continue
		}
		if !seenHeader || fields[0] != "CLIENT_LIST" {
			continue
		}
		name := statusColumn(fields, columns, "Common Name")
		if name == "UNDEF" || !command.ValidLoginName(name) {
			continue
		}
		ip := statusColumn(fields, columns, "Virtual Address")
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			continue
		}
		out[name] = append(out[name], parsed.To4().String())
	}
	return out, seenHeader
}

func openVPNSeatToken(virtual string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(virtual))
	if ip == nil || ip.To4() == nil {
		return "", false
	}
	parts := strings.Split(ip.To4().String(), ".")
	if len(parts) != 4 {
		return "", false
	}
	return strings.Join(parts, "x"), true
}

func openVPNKillLine(status, id, username string) (string, bool) {
	id = strings.TrimSpace(id)
	username = strings.TrimSpace(username)
	if decimalSessionID(id) {
		return "client-kill " + id + "\n", true
	}
	if clientID, ok := openVPNClientID(status, id); ok && decimalSessionID(clientID) {
		return "client-kill " + clientID + "\n", true
	}
	if id == "" && username != "" && !strings.ContainsAny(username, "\r\n ") {
		return "kill " + username + "\n", true
	}
	return "", false
}

func openVPNClientID(body, sessionID string) (string, bool) {
	if sessionID == "" {
		return "", false
	}
	var columns map[string]int
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatusLine(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = clientListColumns(fields)
			continue
		}
		if columns == nil || fields[0] != "CLIENT_LIST" {
			continue
		}
		token, ok := openVPNSeatToken(statusColumn(fields, columns, "Virtual Address"))
		if !ok || token != sessionID {
			continue
		}
		id := statusColumn(fields, columns, "Client ID")
		if decimalSessionID(id) {
			return id, true
		}
	}
	return "", false
}

func decimalSessionID(id string) bool {
	if id == "0" {
		return true
	}
	if id == "" || id[0] < '1' || id[0] > '9' || len(id) > 18 {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

type killedOpenVPN struct {
	Username string
	Token    string
	Since    string
}

func openVPNKilled(body, id, username string) []killedOpenVPN {
	id = strings.TrimSpace(id)
	username = strings.TrimSpace(username)
	var columns map[string]int
	var out []killedOpenVPN
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatusLine(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = clientListColumns(fields)
			continue
		}
		if columns == nil || fields[0] != "CLIENT_LIST" {
			continue
		}
		token, ok := openVPNSeatToken(statusColumn(fields, columns, "Virtual Address"))
		name := statusColumn(fields, columns, "Common Name")
		if !ok || name == "" {
			continue
		}
		switch {
		case decimalSessionID(id):
			ok = statusColumn(fields, columns, "Client ID") == id
		case id != "":
			ok = token == id
		default:
			ok = username != "" && name == username
		}
		if ok {
			out = append(out, killedOpenVPN{Username: name, Token: token, Since: statusColumn(fields, columns, "Connected Since (time_t)")})
		}
	}
	return out
}

const freshOpenVPNWindow = 30 * time.Second

func addFreshOpenVPN(ips map[string][]string) {
	dir := filepath.Join(stateDir, "openvpn", "fresh")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	fresh := map[string]string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := entry.Info()
		if err != nil {
			continue
		}
		ip := strings.ReplaceAll(name, "x", ".")
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil || parsed.To4().String() != ip || time.Since(info.ModTime()) > freshOpenVPNWindow {
			_ = os.Remove(path)
			continue
		}
		body, err := os.ReadFile(path)
		user := strings.TrimSpace(string(body))
		if err != nil || !command.ValidLoginName(user) {
			continue
		}
		fresh[ip] = user
	}
	if len(fresh) == 0 {
		return
	}
	for user, list := range ips {
		kept := list[:0]
		for _, ip := range list {
			if _, ok := fresh[ip]; !ok {
				kept = append(kept, ip)
			}
		}
		ips[user] = kept
	}
	for ip, user := range fresh {
		ips[user] = append(ips[user], ip)
	}
}
