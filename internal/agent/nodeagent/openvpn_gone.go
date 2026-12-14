package nodeagent

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

func readOpenVPNStatus() ([]byte, error) {
	body, err := os.ReadFile(filepath.Join(stateDir, "openvpn", "status.log"))
	if err != nil {
		return nil, err
	}
	return []byte(dropGoneOpenVPN(string(body), filepath.Join(stateDir, "openvpn", "gone"), time.Now())), nil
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
