//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var absorbMu sync.Mutex

func absorbUsage() error {
	return absorbUsageWith(nil)
}

func absorbUsageWith(reads *toolReads) error {
	absorbMu.Lock()
	defer absorbMu.Unlock()
	finals, paths := readFinalCounters()
	samples := append([]counterSample(nil), finals...)
	if rows, ok := readWireGuardCounters(reads); ok {
		samples = append(samples, rows...)
	}
	if rows, ok := readOpenVPNCounters(); ok {
		samples = append(samples, rows...)
	}
	if rows, ok := readCiscoCounters(reads); ok {
		samples = append(samples, rows...)
	}
	if rows, ok := readL2TPCounters(); ok {
		samples = append(samples, rows...)
	}
	if err := rememberUsage(samples); err != nil {
		return err
	}
	for _, path := range paths {
		_ = os.Remove(path)
	}
	return nil
}

func readFinalCounters() ([]counterSample, []string) {
	dir := filepath.Join(stateDir, "final")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var samples []counterSample
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		body, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		sample, ok := parseFinalCounter(string(body))
		if ok {
			samples = append(samples, sample)
		}
		paths = append(paths, path)
	}
	return samples, paths
}

func readWireGuardCounters(reads *toolReads) ([]counterSample, bool) {
	peers, err := loadPeers()
	if err != nil {
		return nil, false
	}
	byKey := map[string]wirePeer{}
	for _, peer := range peers {
		_, key, ok := wireGuardSessionID(peer.Public)
		if ok {
			byKey[key] = peer
		}
	}
	out, err := reads.output(context.Background(), "wg", "show", "apnode0", "transfer")
	if err != nil {
		return nil, false
	}
	var rows []counterSample
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		sessionID, key, ok := wireGuardSessionID(fields[0])
		if !ok || seen[sessionID] {
			continue
		}
		peer, known := byKey[key]
		if !known || peer.User == "" {
			continue
		}
		received, recvErr := strconv.ParseInt(fields[1], 10, 64)
		sent, sentErr := strconv.ParseInt(fields[2], 10, 64)
		if recvErr != nil || sentErr != nil {
			continue
		}
		upload, download := wgDirections(received, sent)
		seen[sessionID] = true
		rows = append(rows, counterSample{User: peer.User, Session: "wireguard:" + sessionID, Upload: upload, Download: download, Life: wirePeerLife(key)})
	}
	return rows, true
}

func readOpenVPNCounters() ([]counterSample, bool) {
	path := filepath.Join(stateDir, "openvpn", "status.log")
	if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) > time.Minute {
		return nil, false
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, os.IsNotExist(err)
	}
	rows := openVPNLive(string(body))
	if rows == nil && !strings.Contains(string(body), "HEADER,CLIENT_LIST") {
		return nil, false
	}
	var samples []counterSample
	for _, row := range rows {
		samples = append(samples, counterSample{User: row.Username, Session: openVPNMeterKey(row.SessionID, row.Connected), Upload: row.RX, Download: row.TX})
	}
	return samples, true
}

func readCiscoCounters(reads *toolReads) ([]counterSample, bool) {
	out, err := reads.output(context.Background(), "occtl", "-n", "-s", ciscoControlSocket(), "--json", "show", "users")
	if err != nil {
		return nil, false
	}
	_, samples, ok := ciscoLive(string(out))
	return samples, ok
}

func readL2TPCounters() ([]counterSample, bool) {
	root := filepath.Join(stateDir, "l2tp", "live")
	users, err := os.ReadDir(root)
	if err != nil {
		return nil, os.IsNotExist(err)
	}
	var samples []counterSample
	for _, user := range users {
		if !user.IsDir() {
			continue
		}
		slots, err := os.ReadDir(filepath.Join(root, user.Name()))
		if err != nil {
			return nil, false
		}
		for _, slot := range slots {
			if slot.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(slot.Name())
			if err != nil || syscall.Kill(pid, 0) != nil {
				continue
			}
			dev, rx, tx, ok := l2tpDeviceCounters(filepath.Join(root, user.Name(), slot.Name()))
			if !ok || dev == "" {
				continue
			}
			upload, download := wgDirections(rx, tx)
			samples = append(samples, counterSample{User: user.Name(), Session: "l2tp:" + slot.Name(), Upload: upload, Download: download, Life: processLife(pid)})
		}
	}
	return samples, true
}

var bootID = sync.OnceValue(func() string {
	body, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(body))
	if len(id) != 36 || strings.Trim(id, "0123456789abcdef-") != "" {
		return ""
	}
	return id
})

func processLife(pid int) string {
	boot := bootID()
	if boot == "" || pid < 2 {
		return ""
	}
	body, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	end := strings.LastIndexByte(string(body), ')')
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(body[end+1:]))
	if len(fields) < 20 {
		return ""
	}
	start, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil || start < 1 {
		return ""
	}
	return strconv.FormatInt(start, 10) + "-" + boot
}

func l2tpDeviceCounters(path string) (string, int64, int64, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		return "", 0, 0, false
	}
	dev := strings.TrimSpace(string(body))
	if !strings.HasPrefix(dev, "ppp") || strings.Contains(dev, "/") || strings.Contains(dev, ".") {
		return "", 0, 0, false
	}
	rx, rxErr := os.ReadFile("/sys/class/net/" + dev + "/statistics/rx_bytes")
	tx, txErr := os.ReadFile("/sys/class/net/" + dev + "/statistics/tx_bytes")
	if rxErr != nil || txErr != nil {
		return dev, 0, 0, false
	}
	received, recvErr := strconv.ParseInt(strings.TrimSpace(string(rx)), 10, 64)
	sent, sentErr := strconv.ParseInt(strings.TrimSpace(string(tx)), 10, 64)
	if recvErr != nil || sentErr != nil {
		return dev, 0, 0, false
	}
	return dev, received, sent, true
}
