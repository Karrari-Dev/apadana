package localnode

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"apadana.local/apadana/internal/protocols/sessionview"
)

func appliedStopsPath(dir string) (string, bool) {
	if dir == "" || dir != filepath.Clean(dir) || !filepath.IsAbs(dir) || strings.Contains(dir, "..") {
		return "", false
	}
	return filepath.Join(dir, "applied-stops"), true
}

func stopLineKey(line string) (string, bool) {
	if _, ok := sessionview.StopStamp(line); !ok {
		return "", false
	}
	return strings.Join(strings.Fields(line), " "), true
}

func loadAppliedStops(dir string) map[string]bool {
	out := map[string]bool{}
	path, ok := appliedStopsPath(dir)
	if !ok {
		return out
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > 64<<20 {
		return out
	}
	for _, line := range strings.Split(string(body), "\n") {
		key, good := stopLineKey(line)
		if !good {
			continue
		}
		out[key] = true
	}
	return out
}

func pruneAppliedStops(applied map[string]bool, body string) {
	if len(applied) == 0 {
		return
	}
	present := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		key, ok := stopLineKey(line)
		if ok {
			present[key] = true
		}
	}
	for key := range applied {
		if !present[key] {
			delete(applied, key)
		}
	}
}

func saveAppliedStops(dir string, applied map[string]bool) {
	path, ok := appliedStopsPath(dir)
	if !ok {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	if info, err = os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return
	}
	keys := make([]string, 0, len(applied))
	for key := range applied {
		if _, good := stopLineKey(key); good {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key)
		b.WriteByte('\n')
	}
	temporary := path + ".next"
	if err = os.WriteFile(temporary, []byte(b.String()), 0600); err != nil {
		return
	}
	if err = os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
	}
}
