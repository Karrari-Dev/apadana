package nodeagent

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

func ciscoLive(body string) ([]liveReport, []counterSample, bool) {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil, nil, true
	}
	var raw []map[string]any
	if json.Unmarshal([]byte(body), &raw) != nil {
		return nil, nil, false
	}
	var rows []liveReport
	var samples []counterSample
	seen := map[string]bool{}
	for _, entry := range raw {
		name, _ := entry["Username"].(string)
		name = strings.TrimSpace(name)
		if name == "" || name == "(none)" || name == "[unknown]" {
			continue
		}
		id := ciscoID(entry["ID"])
		if !decimalSessionID(id) || seen[id] {
			continue
		}
		seen[id] = true
		ip, _ := entry["IPv4"].(string)
		ip = strings.TrimSpace(ip)
		dev, _ := entry["Device"].(string)
		row := liveReport{Protocol: "anyconnect", SessionID: id, Username: name, ClientIP: ip, Device: strings.TrimSpace(dev)}
		if at, _ := entry["Connected at"].(string); at != "" {
			if when, err := time.ParseInLocation("2006-01-02 15:04", strings.TrimSpace(at), time.Local); err == nil {
				row.Connected = when.Unix()
			}
		}
		rx, rxOK := ciscoCounter(entry["RX"])
		tx, txOK := ciscoCounter(entry["TX"])
		if rxOK && txOK {
			row.RX = rx
			row.TX = tx
			samples = append(samples, counterSample{User: name, Session: "anyconnect:" + id, Upload: rx, Download: tx, Life: ciscoLife(entry["raw_connected_at"], row.Connected)})
		}
		rows = append(rows, row)
	}
	return rows, samples, true
}

func ciscoLife(raw any, connected int64) string {
	if at, ok := raw.(float64); ok && at > 0 && at < 1<<40 && at == float64(int64(at)) {
		return strconv.FormatInt(int64(at), 10)
	}
	if connected > 0 {
		return strconv.FormatInt(connected, 10)
	}
	return ""
}

func ciscoID(value any) string {
	switch item := value.(type) {
	case float64:
		if item <= 0 || item > 1<<31 || item != float64(int64(item)) {
			return ""
		}
		return strconv.FormatInt(int64(item), 10)
	case string:
		return strings.TrimSpace(item)
	default:
		return ""
	}
}

func ciscoCounter(value any) (int64, bool) {
	switch item := value.(type) {
	case float64:
		if item < 0 || item != float64(int64(item)) {
			return 0, false
		}
		return int64(item), true
	case string:
		return statusCounter(strings.TrimSpace(item))
	default:
		return 0, false
	}
}
