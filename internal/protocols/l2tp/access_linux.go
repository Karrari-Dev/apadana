//go:build linux

package l2tp

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

func EnforceLimit(dir, name string, limit Limit) (accounting.Sample, bool, error) {
	if !exactProductDir(dir) || !command.ValidLoginName(name) {
		return accounting.Sample{}, false, ErrInvalid
	}
	if err := publishConnectionCap(dir, name, limit.Connections); err != nil {
		return accounting.Sample{}, false, fmt.Errorf("connection cap: %w", err)
	}
	calls, err := liveCalls(name)
	if err != nil {
		return accounting.Sample{}, false, fmt.Errorf("live calls: %w", err)
	}
	if err = absorbL2TPFinal(dir, name); err != nil {
		return accounting.Sample{}, false, fmt.Errorf("final: %w", err)
	}
	rows, err := loadUsage(dir)
	if err != nil {
		return accounting.Sample{}, false, fmt.Errorf("usage: %w", err)
	}
	totalUp, totalDown, next, err := projectCalls(rows, name, calls)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if next, err = foldEnded(next, name, calls, time.Now()); err != nil {
		return accounting.Sample{}, false, fmt.Errorf("fold: %w", err)
	}
	closed, err := LimitClosed(limit, totalUp, totalDown)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	sample, err := storeUsage(dir, name, rows, next)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if !closed {
		liveCount, countErr := countLiveCalls(name)
		if countErr != nil {
			return accounting.Sample{}, false, fmt.Errorf("count calls: %w", countErr)
		}
		if admissionFull(liveCount, limit.Connections) {
			if err = holdName(dir, name); err != nil {
				return accounting.Sample{}, false, err
			}
			return sample, false, nil
		}
		if err = releaseName(dir, name); err != nil {
			return accounting.Sample{}, false, err
		}
		return sample, false, nil
	}
	if err = holdName(dir, name); err != nil {
		return accounting.Sample{}, false, err
	}
	if err = signalRecordedCall(name); err != nil {
		return accounting.Sample{}, false, err
	}
	return sample, true, nil
}

// RetireLogin removes name-keyed state after the login has been unpublished.
func RetireLogin(dir, name string) error {
	if !exactProductDir(dir) || !command.ValidLoginName(name) {
		return ErrInvalid
	}
	if err := holdName(dir, name); err != nil {
		return err
	}
	if err := signalRecordedCall(name); err != nil {
		return err
	}
	if count, err := countLiveCalls(name); err != nil || count > 0 {
		return ErrDaemon
	}
	rows, err := loadUsage(dir)
	if err != nil {
		return err
	}
	rows = slices.DeleteFunc(rows, func(row usageRow) bool { return row.name == name })
	if err = saveUsage(dir, rows); err != nil {
		return err
	}
	for _, directory := range []string{"final", "live", "calls"} {
		if err = os.RemoveAll(filepath.Join(dir, directory, name)); err != nil {
			return err
		}
	}
	if err = publishConnectionCap(dir, name, nil); err != nil {
		return err
	}
	return releaseName(dir, name)
}

func countLiveCalls(name string) (int, error) {
	if !command.ValidLoginName(name) {
		return 0, ErrInvalid
	}
	seen := make(map[int]bool)
	n := 0
	add := func(pid int) {
		if pid <= 1 || seen[pid] {
			return
		}
		args, err := commandArgs(pid)
		if err != nil || !pppdCommandAccepted(args) {
			return
		}
		seen[pid] = true
		n++
	}
	entries, err := os.ReadDir(filepath.Join(ProductDirectory, "live", name))
	if err != nil && !os.IsNotExist(err) {
		return 0, ErrInvalid
	}
	for _, entry := range entries {
		if pid, ok := pidLine([]byte(entry.Name())); ok {
			add(pid)
		}
	}
	paths, err := callPaths(name)
	if err != nil {
		return 0, err
	}
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			return 0, ErrInvalid
		}
		if pid, ok := pidLine(body); ok {
			add(pid)
		}
	}
	return n, nil
}

func callPaths(name string) ([]string, error) {
	if !command.ValidLoginName(name) {
		return nil, ErrInvalid
	}
	path := filepath.Join(ProductDirectory, "calls", name)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInvalid
	}
	if info.Mode().IsRegular() {
		return []string{path}, nil
	}
	if !info.IsDir() {
		return nil, ErrInvalid
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, ErrInvalid
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		out = append(out, filepath.Join(path, entry.Name()))
	}
	return out, nil
}

func liveCalls(name string) ([]usageRow, error) {
	paths, err := callPaths(name)
	if err != nil {
		return nil, err
	}
	var out []usageRow
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, ErrInvalid
		}
		pid, ok := pidLine(body)
		iface, ifaceOK := callIface(body)
		if !ok || !ifaceOK || !recordedCallAlive(path, pid) {
			continue
		}
		upload, download, err := readIfaceUsage(iface)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, usageRow{name: name, id: strconv.Itoa(pid), upload: upload, download: download, life: processLife(pid)})
	}
	return out, nil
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
	if boot == "" {
		return ""
	}
	body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	end := bytes.LastIndexByte(body, ')')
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

func readIfaceUsage(iface string) (int64, int64, error) {
	if !pppIface(iface) {
		return 0, 0, ErrInvalid
	}
	upload, err := readCounter(filepath.Join("/sys/class/net", iface, "statistics", "rx_bytes"))
	if err != nil {
		return 0, 0, err
	}
	download, err := readCounter(filepath.Join("/sys/class/net", iface, "statistics", "tx_bytes"))
	if err != nil {
		return 0, 0, err
	}
	return upload, download, nil
}

func readCounter(path string) (int64, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	text := string(bytesTrim(body))
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != text {
		return 0, ErrInvalid
	}
	return value, nil
}

func bytesTrim(body []byte) []byte {
	for len(body) > 0 && (body[len(body)-1] == '\n' || body[len(body)-1] == ' ') {
		body = body[:len(body)-1]
	}
	return body
}
