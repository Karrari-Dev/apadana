package openvpn

import (
	"fmt"
	"io"
	"net"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

const maxLiveSessions = 1 << 18

type LiveSession struct {
	Name      string
	ClientID  string
	RealHost  string
	Virtual   string
	Upload    int64
	Download  int64
	Connected int64
}

func (LiveSession) String() string   { return "openvpn.Session[REDACTED]" }
func (LiveSession) GoString() string { return "openvpn.Session[REDACTED]" }
func (LiveSession) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "openvpn.Session[REDACTED]")
}

func parseLiveSessions(body string) ([]LiveSession, error) {
	columns := map[string]int{}
	seenHeader := false
	seenID := map[string]bool{}
	var out []LiveSession
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatus(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			next, err := clientColumns(fields)
			if err != nil {
				return nil, err
			}
			columns = next
			seenHeader = true
			continue
		}
		if fields[0] != "CLIENT_LIST" {
			continue
		}
		if !seenHeader {
			return nil, ErrDaemon
		}
		if pendingClient(fields, columns) {
			continue
		}
		row, err := liveRow(fields, columns)
		if err != nil {
			return nil, err
		}
		if seenID[row.ClientID] || len(out) == maxLiveSessions {
			return nil, ErrDaemon
		}
		seenID[row.ClientID] = true
		out = append(out, row)
	}
	if !seenHeader {
		return nil, ErrDaemon
	}
	return out, nil
}

func clientColumns(fields []string) (map[string]int, error) {
	columns := make(map[string]int, len(fields)-2)
	for i, name := range fields[2:] {
		if name == "" {
			return nil, ErrDaemon
		}
		if _, exists := columns[name]; exists {
			return nil, ErrDaemon
		}
		columns[name] = i
	}
	for _, name := range []string{"Common Name", "Real Address", "Virtual Address", "Bytes Received", "Bytes Sent", "Connected Since (time_t)", "Client ID"} {
		if _, ok := columns[name]; !ok {
			return nil, ErrDaemon
		}
	}
	return columns, nil
}

func liveRow(fields []string, columns map[string]int) (LiveSession, error) {
	name, ok := statusField(fields, columns, "Common Name")
	host, hostOK := statusField(fields, columns, "Real Address")
	virtual, virtualOK := statusField(fields, columns, "Virtual Address")
	rx, rxOK := statusField(fields, columns, "Bytes Received")
	tx, txOK := statusField(fields, columns, "Bytes Sent")
	when, whenOK := statusField(fields, columns, "Connected Since (time_t)")
	id, idOK := statusField(fields, columns, "Client ID")
	if !ok || !hostOK || !virtualOK || !rxOK || !txOK || !whenOK || !idOK || !command.ValidID(name) || !canonicalID(id) {
		return LiveSession{}, ErrDaemon
	}
	real, good := splitRealHost(host)
	if !good || !emptyOrIPv4(virtual) {
		return LiveSession{}, ErrDaemon
	}
	upload, err := parseCounter(rx)
	if err != nil {
		return LiveSession{}, ErrDaemon
	}
	download, err := parseCounter(tx)
	if err != nil {
		return LiveSession{}, ErrDaemon
	}
	connected, err := parseCounter(when)
	if err != nil || connected < 1 || connected > 253402300799 {
		return LiveSession{}, ErrDaemon
	}
	return LiveSession{Name: name, ClientID: id, RealHost: real, Virtual: virtual, Upload: upload, Download: download, Connected: connected}, nil
}

func SeatToken(ip string) (string, bool) {
	if !canonicalIPv4(ip) {
		return "", false
	}
	return strings.ReplaceAll(ip, ".", "x"), true
}

func pendingClient(fields []string, columns map[string]int) bool {
	v4, ok := statusField(fields, columns, "Virtual Address")
	if !ok || v4 != "" {
		return false
	}
	v6, ok := statusField(fields, columns, "Virtual IPv6 Address")
	return !ok || v6 == ""
}

func statusField(fields []string, columns map[string]int, name string) (string, bool) {
	at, ok := columns[name]
	if !ok || at < 0 || 1+at >= len(fields) {
		return "", false
	}
	return fields[1+at], true
}

func splitRealHost(address string) (string, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || !canonicalIPv4(host) {
		return "", false
	}
	number, err := parseCounter(port)
	if err != nil || number < 1 || number > 65535 {
		return "", false
	}
	return host, true
}

func emptyOrIPv4(value string) bool {
	return value == "" || canonicalIPv4(value)
}

func canonicalIPv4(host string) bool {
	ip := net.ParseIP(host).To4()
	return ip != nil && ip.String() == host && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}
