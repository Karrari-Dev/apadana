package nodeagent

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

func readOpenVPNStatus() ([]byte, error) {
	dir := filepath.Join(stateDir, "openvpn")
	goneDir := filepath.Join(dir, "gone")
	now := time.Now()
	body, err := os.ReadFile(filepath.Join(dir, "status.log"))
	tcpBody, tcpErr := os.ReadFile(filepath.Join(dir, "status-tcp.log"))
	if err != nil && tcpErr != nil {
		return nil, err
	}
	var merged strings.Builder
	if err == nil {
		merged.WriteString(dropGoneOpenVPN(string(body), goneDir, now))
	}
	if tcpErr == nil {
		cleaned := dropGoneOpenVPN(string(tcpBody), goneDir, now)
		if merged.Len() == 0 {
			merged.WriteString(cleaned)
		} else {
			for _, line := range strings.Split(cleaned, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "CLIENT_LIST,") {
					merged.WriteByte('\n')
					merged.WriteString(line)
				}
			}
		}
	}
	return []byte(merged.String()), nil
}

func dropGoneOpenVPN(body, dir string, now time.Time) string {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return body
	}
	gone := map[string]string{}
	aged := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		gone[entry.Name()] = strings.TrimSpace(string(raw))
		aged[entry.Name()] = now.Sub(info.ModTime()) > 2*time.Minute
	}
	var columns map[string]int
	listed := map[string]bool{}
	lines := strings.Split(body, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		fields := splitStatusLine(line)
		if len(fields) > 2 && fields[0] == "HEADER" && fields[1] == "CLIENT_LIST" {
			columns = clientListColumns(fields)
		}
		if columns != nil && len(fields) > 0 && fields[0] == "CLIENT_LIST" {
			token, ok := openVPNSeatToken(statusColumn(fields, columns, "Virtual Address"))
			since := statusColumn(fields, columns, "Connected Since (time_t)")
			if ok {
				if want, found := gone[token]; found && want != "" && want == since {
					listed[token] = true
					continue
				}
			}
		}
		kept = append(kept, line)
	}
	for name := range gone {
		if !listed[name] && aged[name] {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	return strings.Join(kept, "\n")
}
