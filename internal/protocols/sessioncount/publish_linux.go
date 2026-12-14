//go:build linux

package sessioncount

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

const publishedDir = "/run/apadana/session-count"

func Published(name string) int {
	if !command.ValidLoginName(name) {
		return 0
	}
	body, err := os.ReadFile(filepath.Join(publishedDir, name))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || n < 0 || n > 100000 {
		return 0
	}
	return n
}

func PublishedAll() map[string]int {
	entries, err := os.ReadDir(publishedDir)
	if err != nil {
		return map[string]int{}
	}
	out := make(map[string]int, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if n := Published(entry.Name()); n > 0 {
			out[entry.Name()] = n
		}
	}
	return out
}

func WriteAll() {
	if _, err := os.Stat("/run/apadana"); err != nil {
		return
	}
	if err := os.MkdirAll(publishedDir, 0755); err != nil {
		return
	}
	_ = os.Chmod(publishedDir, 0755)
	totals := map[string]int{}
	if body, err := os.ReadFile("/var/lib/apadana/openvpn/names"); err == nil {
		for _, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 || !command.ValidLoginName(fields[1]) {
				continue
			}
			totals[fields[1]] += countFiles(filepath.Join("/var/lib/apadana/openvpn/live", fields[0]))
		}
	}
	addUsers("/var/lib/apadana/ocserv/live", totals)
	addUsers("/var/lib/apadana/l2tp/live", totals)
	addUsers(LiveDir, totals)
	entries, err := os.ReadDir(publishedDir)
	if err != nil {
		return
	}
	published.Lock()
	defer published.Unlock()
	now := time.Now()
	full := now.Sub(published.full) >= time.Minute
	if full {
		published.full = now
		published.counts = map[string]int{}
	}
	present := make(map[string]bool, len(entries))
	for _, entry := range entries {
		present[entry.Name()] = true
		if _, ok := totals[entry.Name()]; !ok {
			_ = os.Remove(filepath.Join(publishedDir, entry.Name()))
			delete(published.counts, entry.Name())
		}
	}
	for name := range published.counts {
		if _, ok := totals[name]; !ok {
			delete(published.counts, name)
		}
	}
	for name, total := range totals {
		if last, ok := published.counts[name]; ok && last == total && present[name] {
			continue
		}
		path := filepath.Join(publishedDir, name)
		if os.WriteFile(path, []byte(strconv.Itoa(total)+"\n"), 0644) == nil && os.Chmod(path, 0644) == nil {
			published.counts[name] = total
		}
	}
}

var published struct {
	sync.Mutex
	full   time.Time
	counts map[string]int
}

func addUsers(dir string, totals map[string]int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !command.ValidLoginName(entry.Name()) {
			continue
		}
		totals[entry.Name()] += countFiles(filepath.Join(dir, entry.Name()))
	}
}

func countFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			n++
		}
	}
	return n
}
