package openvpn

import (
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

type Traffic struct {
	UploadBytes   int64
	DownloadBytes int64
}

type usageRow struct {
	name, id         string
	upload, download int64
}

func parseAllStatusUsage(body string) ([]usageRow, error) {
	columns := map[string]int{}
	var rows []usageRow
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatus(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = map[string]int{}
			for i, column := range fields[2:] {
				columns[column] = i
			}
			if _, ok := columns["Common Name"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Bytes Received"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Bytes Sent"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Client ID"]; !ok {
				return nil, ErrDaemon
			}
			continue
		}
		if fields[0] != "CLIENT_LIST" {
			continue
		}
		if len(columns) == 0 {
			return nil, ErrDaemon
		}
		nameAt := columns["Common Name"]
		rxAt := columns["Bytes Received"]
		txAt := columns["Bytes Sent"]
		idAt := columns["Client ID"]
		need := nameAt
		if rxAt > need {
			need = rxAt
		}
		if txAt > need {
			need = txAt
		}
		if idAt > need {
			need = idAt
		}
		if len(fields) < need+2 {
			return nil, ErrDaemon
		}
		name := fields[1+nameAt]
		if !command.ValidID(name) || pendingClient(fields, columns) {
			continue
		}
		id, ok := sessionKey(fields, columns, fields[1+idAt])
		upload, err := parseCounter(fields[1+rxAt])
		if err != nil || !ok {
			return nil, ErrDaemon
		}
		download, err := parseCounter(fields[1+txAt])
		if err != nil || !canonicalID(id) || seen[id] {
			return nil, ErrDaemon
		}
		seen[id] = true
		rows = append(rows, usageRow{name: name, id: id, upload: upload, download: download})
	}
	if len(columns) == 0 && strings.Contains(body, "CLIENT_LIST,") {
		return nil, ErrDaemon
	}
	return rows, nil
}

func parseStatusClients(body, name string) ([]usageRow, error) {
	if !command.ValidID(name) {
		return nil, ErrInvalid
	}
	columns := map[string]int{}
	var rows []usageRow
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatus(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = map[string]int{}
			for i, column := range fields[2:] {
				columns[column] = i
			}
			if _, ok := columns["Common Name"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Bytes Received"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Bytes Sent"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Client ID"]; !ok {
				return nil, ErrDaemon
			}
			continue
		}
		if fields[0] != "CLIENT_LIST" {
			continue
		}
		if len(columns) == 0 {
			return nil, ErrDaemon
		}
		nameAt := columns["Common Name"]
		rxAt := columns["Bytes Received"]
		txAt := columns["Bytes Sent"]
		idAt := columns["Client ID"]
		need := nameAt
		if rxAt > need {
			need = rxAt
		}
		if txAt > need {
			need = txAt
		}
		if idAt > need {
			need = idAt
		}
		if len(fields) < need+2 {
			return nil, ErrDaemon
		}
		if fields[1+nameAt] != name || pendingClient(fields, columns) {
			continue
		}
		id, ok := sessionKey(fields, columns, fields[1+idAt])
		upload, err := parseCounter(fields[1+rxAt])
		if err != nil || !ok {
			return nil, ErrDaemon
		}
		download, err := parseCounter(fields[1+txAt])
		if err != nil || !canonicalID(id) || seen[id] {
			return nil, ErrDaemon
		}
		seen[id] = true
		rows = append(rows, usageRow{name: name, id: id, upload: upload, download: download})
	}
	if len(columns) == 0 && strings.Contains(body, "CLIENT_LIST,") {
		return nil, ErrDaemon
	}
	return rows, nil
}

func parseStatusUsage(body, name string) (id string, upload, download int64, found bool, err error) {
	if !command.ValidID(name) {
		return "", 0, 0, false, ErrInvalid
	}
	columns := map[string]int{}
	var matched int
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatus(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = map[string]int{}
			for i, column := range fields[2:] {
				columns[column] = i
			}
			if _, ok := columns["Common Name"]; !ok {
				return "", 0, 0, false, ErrDaemon
			}
			if _, ok := columns["Bytes Received"]; !ok {
				return "", 0, 0, false, ErrDaemon
			}
			if _, ok := columns["Bytes Sent"]; !ok {
				return "", 0, 0, false, ErrDaemon
			}
			if _, ok := columns["Client ID"]; !ok {
				return "", 0, 0, false, ErrDaemon
			}
			continue
		}
		if fields[0] != "CLIENT_LIST" {
			continue
		}
		if len(columns) == 0 {
			return "", 0, 0, false, ErrDaemon
		}
		nameAt := columns["Common Name"]
		rxAt := columns["Bytes Received"]
		txAt := columns["Bytes Sent"]
		idAt := columns["Client ID"]
		need := nameAt
		if rxAt > need {
			need = rxAt
		}
		if txAt > need {
			need = txAt
		}
		if idAt > need {
			need = idAt
		}
		if len(fields) < need+2 {
			return "", 0, 0, false, ErrDaemon
		}
		if fields[1+nameAt] != name || pendingClient(fields, columns) {
			continue
		}
		matched++
		if matched > 1 {
			return "", 0, 0, false, ErrDaemon
		}
		id = fields[1+idAt]
		upload, err = parseCounter(fields[1+rxAt])
		if err != nil {
			return "", 0, 0, false, ErrDaemon
		}
		download, err = parseCounter(fields[1+txAt])
		if err != nil || !canonicalID(id) {
			return "", 0, 0, false, ErrDaemon
		}
		found = true
	}
	if len(columns) == 0 && strings.Contains(body, "CLIENT_LIST,") {
		return "", 0, 0, false, ErrDaemon
	}
	return id, upload, download, found, nil
}

func sessionKey(fields []string, columns map[string]int, id string) (string, bool) {
	if !canonicalID(id) {
		return "", false
	}
	at, ok := columns["Connected Since (time_t)"]
	if !ok {
		return id, true
	}
	if len(fields) < at+2 {
		return "", false
	}
	since, err := parseCounter(fields[1+at])
	if err != nil {
		return "", false
	}
	cid, err := parseCounter(id)
	if err != nil || since < 1 || since > 9999999999 || cid > 99999999 {
		return "", false
	}
	return strconv.FormatInt(since*100000000+cid, 10), true
}

func splitStatus(line string) []string {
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

func parseCounter(field string) (int64, error) {
	if field == "" || field[0] == '+' || field[0] == '-' {
		return 0, ErrInvalid
	}
	value, err := strconv.ParseInt(field, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != field {
		return 0, ErrInvalid
	}
	return value, nil
}

func canonicalID(id string) bool {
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

func commitSessionUsage(dir, name, id string, upload, download int64) (accounting.Sample, error) {
	return commitSessionRows(dir, name, []usageRow{{name: name, id: id, upload: upload, download: download}})
}

func commitSessionRows(dir, name string, live []usageRow) (accounting.Sample, error) {
	if !command.ValidID(name) {
		return accounting.Sample{}, ErrInvalid
	}
	for _, item := range live {
		if !canonicalID(item.id) || item.upload < 0 || item.download < 0 {
			return accounting.Sample{}, ErrInvalid
		}
	}
	seq, rows, err := loadUsage(dir)
	if err != nil {
		return accounting.Sample{}, err
	}
	changed := false
	for _, item := range live {
		found := false
		for i := range rows {
			if rows[i].name != name || rows[i].id != item.id {
				continue
			}
			if item.upload < rows[i].upload || item.download < rows[i].download {
				return accounting.Sample{}, ErrInvalid
			}
			found = true
			if item.upload == rows[i].upload && item.download == rows[i].download {
				continue
			}
			rows[i].upload = item.upload
			rows[i].download = item.download
			changed = true
		}
		if !found {
			if len(rows) == 1<<17 {
				return accounting.Sample{}, ErrInvalid
			}
			rows = append(rows, usageRow{name: name, id: item.id, upload: item.upload, download: item.download})
			changed = true
		}
	}
	if !changed {
		return usageSample(name, seq[name], rows)
	}
	seq[name]++
	if err = saveUsage(dir, seq, rows); err != nil {
		return accounting.Sample{}, err
	}
	return usageSample(name, seq[name], rows)
}

func recordedSample(dir, name string) (accounting.Sample, bool, error) {
	if !command.ValidID(name) {
		return accounting.Sample{}, false, ErrInvalid
	}
	var sample accounting.Sample
	var found bool
	var sampleErr error
	if err := viewUsage(dir, func(seq map[string]int64, rows []usageRow) {
		for _, row := range rows {
			if row.name == name {
				sample, sampleErr = usageSample(name, seq[name], rows)
				found = true
				return
			}
		}
	}); err != nil {
		return accounting.Sample{}, false, err
	}
	if !found {
		return accounting.Sample{}, false, nil
	}
	return sample, sampleErr == nil, sampleErr
}

func usageSample(name string, seq int64, rows []usageRow) (accounting.Sample, error) {
	if !command.ValidID(name) || seq < 1 {
		return accounting.Sample{}, ErrInvalid
	}
	var upload, download int64
	var count int
	for _, row := range rows {
		if row.name != name {
			continue
		}
		var err error
		upload, err = addUsage(upload, row.upload)
		if err != nil {
			return accounting.Sample{}, err
		}
		download, err = addUsage(download, row.download)
		if err != nil {
			return accounting.Sample{}, err
		}
		count++
	}
	if count == 0 {
		return accounting.Sample{}, ErrInvalid
	}
	return accounting.Sample{Lifetime: name, Sequence: seq, UploadBytes: upload, DownloadBytes: download}, nil
}

func addUsage(a, b int64) (int64, error) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, ErrInvalid
	}
	return a + b, nil
}

type usageCache struct {
	mu    sync.Mutex
	path  string
	ino   uint64
	size  int64
	mtime int64
	seq   map[string]int64
	rows  []usageRow
}

var parsedUsage usageCache

func loadUsage(dir string) (map[string]int64, []usageRow, error) {
	var seq map[string]int64
	var rows []usageRow
	err := viewUsage(dir, func(s map[string]int64, r []usageRow) {
		seq, rows = maps.Clone(s), slices.Clone(r)
	})
	return seq, rows, err
}

func viewUsage(dir string, read func(map[string]int64, []usageRow)) error {
	path := filepath.Join(dir, "usage")
	parsedUsage.mu.Lock()
	defer parsedUsage.mu.Unlock()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		read(map[string]int64{}, nil)
		return nil
	}
	if err != nil {
		return ErrInvalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ErrInvalid
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrInvalid
	}
	c := &parsedUsage
	if c.seq != nil && c.path == path && c.ino == stat.Ino && c.size == info.Size() && c.mtime == info.ModTime().UnixNano() {
		read(c.seq, c.rows)
		return nil
	}
	body, err := io.ReadAll(f)
	if err != nil {
		return ErrInvalid
	}
	seq, rows, err := parseUsage(body)
	if err != nil {
		c.seq, c.rows = nil, nil
		return err
	}
	c.path, c.ino, c.size, c.mtime, c.seq, c.rows = path, stat.Ino, info.Size(), info.ModTime().UnixNano(), seq, rows
	read(seq, rows)
	return nil
}

func parseUsage(body []byte) (map[string]int64, []usageRow, error) {
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) == 0 || lines[0] != "1" {
		return nil, nil, ErrInvalid
	}
	seq := map[string]int64{}
	var rows []usageRow
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		if line == "" {
			return nil, nil, ErrInvalid
		}
		fields := strings.Split(line, " ")
		switch fields[0] {
		case "seq":
			if len(fields) != 3 || !command.ValidID(fields[1]) || seq[fields[1]] != 0 {
				return nil, nil, ErrInvalid
			}
			value, conv := parseCounter(fields[2])
			if conv != nil || value < 1 {
				return nil, nil, ErrInvalid
			}
			seq[fields[1]] = value
		case "fold":
			if len(fields) != 5 || !command.ValidID(fields[1]) || seen[fields[1]+" "+foldID] {
				return nil, nil, ErrInvalid
			}
			mark, conv := parseCounter(fields[2])
			if conv != nil {
				return nil, nil, ErrInvalid
			}
			upload, conv := parseCounter(fields[3])
			if conv != nil {
				return nil, nil, ErrInvalid
			}
			download, conv := parseCounter(fields[4])
			if conv != nil {
				return nil, nil, ErrInvalid
			}
			seen[fields[1]+" "+foldID] = true
			if mark > 0 {
				seq[foldKey(fields[1])] = mark
			}
			rows = append(rows, usageRow{name: fields[1], id: foldID, upload: upload, download: download})
		case "use":
			if len(fields) != 5 || !command.ValidID(fields[1]) || !canonicalID(fields[2]) {
				return nil, nil, ErrInvalid
			}
			key := fields[1] + " " + fields[2]
			if seen[key] {
				return nil, nil, ErrInvalid
			}
			upload, conv := parseCounter(fields[3])
			if conv != nil {
				return nil, nil, ErrInvalid
			}
			download, conv := parseCounter(fields[4])
			if conv != nil {
				return nil, nil, ErrInvalid
			}
			seen[key] = true
			rows = append(rows, usageRow{name: fields[1], id: fields[2], upload: upload, download: download})
		default:
			return nil, nil, ErrInvalid
		}
	}
	named := make(map[string]bool, len(seq))
	for _, row := range rows {
		if seq[row.name] < 1 {
			return nil, nil, ErrInvalid
		}
		named[row.name] = true
	}
	counted := 0
	for key := range seq {
		if name, ok := strings.CutPrefix(key, "fold "); ok {
			if !named[name] {
				return nil, nil, ErrInvalid
			}
			continue
		}
		counted++
	}
	if len(named) != counted {
		return nil, nil, ErrInvalid
	}
	return seq, rows, nil
}

func saveUsage(dir string, seq map[string]int64, rows []usageRow) error {
	b := make([]byte, 0, 2+len(rows)*72)
	b = append(b, "1\n"...)
	written := make(map[string]bool, len(seq))
	for _, row := range rows {
		if written[row.name] {
			continue
		}
		b = append(b, "seq "...)
		b = append(b, row.name...)
		b = append(b, ' ')
		b = strconv.AppendInt(b, seq[row.name], 10)
		b = append(b, '\n')
		written[row.name] = true
	}
	for _, row := range rows {
		if row.id == foldID {
			b = append(b, "fold "...)
			b = append(b, row.name...)
			b = append(b, ' ')
			b = strconv.AppendInt(b, seq[foldKey(row.name)], 10)
		} else {
			b = append(b, "use "...)
			b = append(b, row.name...)
			b = append(b, ' ')
			b = append(b, row.id...)
		}
		b = append(b, ' ')
		b = strconv.AppendInt(b, row.upload, 10)
		b = append(b, ' ')
		b = strconv.AppendInt(b, row.download, 10)
		b = append(b, '\n')
	}
	path := filepath.Join(dir, "usage")
	parsedUsage.mu.Lock()
	defer parsedUsage.mu.Unlock()
	parsedUsage.seq, parsedUsage.rows = nil, nil
	stat, err := replaceUsage(path, b)
	if err != nil {
		return err
	}
	kept := make(map[string]int64, len(written))
	for name := range written {
		kept[name] = seq[name]
		if mark := seq[foldKey(name)]; mark > 0 {
			kept[foldKey(name)] = mark
		}
	}
	c := &parsedUsage
	c.path, c.ino, c.size, c.mtime, c.seq, c.rows = path, stat.ino, stat.size, stat.mtime, kept, slices.Clone(rows)
	return nil
}

type usageStat struct {
	ino   uint64
	size  int64
	mtime int64
}

func absorbOpenVPNFinal(dir, name string, live []usageRow) error {
	if !command.ValidID(name) {
		return ErrInvalid
	}
	folder := filepath.Join(dir, "final", name)
	entries, err := os.ReadDir(folder)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrInvalid
	}
	for _, entry := range entries {
		file := entry.Name()
		if strings.HasPrefix(file, ".") || !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(folder, file)
		when, ok := finalWhen(file)
		if !ok {
			if err = os.Remove(path); err != nil {
				return ErrInvalid
			}
			continue
		}
		if sessionLive(live, when) {
			continue
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return ErrInvalid
		}
		fields := strings.Fields(string(body))
		if len(fields) == 2 {
			upload, upErr := parseCounter(fields[0])
			download, downErr := parseCounter(fields[1])
			if upErr == nil && downErr == nil {
				seq, rows, loadErr := loadUsage(dir)
				if loadErr != nil {
					return loadErr
				}
				if id, found := finalSessionID(rows, name, when, upload, download); found && !foldedFinal(seq, rows, name, when) {
					if _, err = commitSessionUsage(dir, name, id, upload, download); err != nil {
						return err
					}
				}
			}
		}
		if err = os.Remove(path); err != nil {
			return ErrInvalid
		}
	}
	return nil
}

func finalWhen(file string) (int64, bool) {
	stamp, token, ok := strings.Cut(file, "-")
	if !ok || strings.Count(token, "x") != 3 {
		return 0, false
	}
	when, err := parseCounter(stamp)
	if err != nil || when < 1 || when > 9999999999 {
		return 0, false
	}
	return when, true
}

func sessionWhen(id string) int64 {
	value, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0
	}
	return value / 100000000
}

func sessionLive(live []usageRow, when int64) bool {
	for _, row := range live {
		if sessionWhen(row.id) == when {
			return true
		}
	}
	return false
}

func finalSessionID(rows []usageRow, name string, when, upload, download int64) (string, bool) {
	var fits []string
	seen := 0
	for _, row := range rows {
		if row.name != name || sessionWhen(row.id) != when {
			continue
		}
		seen++
		if upload >= row.upload && download >= row.download {
			fits = append(fits, row.id)
		}
	}
	if len(fits) == 1 {
		return fits[0], true
	}
	if seen == 0 {
		return strconv.FormatInt(when*100000000+99999999, 10), true
	}
	return "", false
}

func replaceUsage(path string, body []byte) (usageStat, error) {
	tmp := path + ".new"
	if err := writePrivate(tmp, body, 0600); err != nil {
		return usageStat{}, ErrInvalid
	}
	info, err := os.Stat(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return usageStat{}, ErrInvalid
	}
	raw, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = os.Remove(tmp)
		return usageStat{}, ErrInvalid
	}
	stat := usageStat{ino: raw.Ino, size: info.Size(), mtime: info.ModTime().UnixNano()}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		if err = os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return usageStat{}, ErrInvalid
		}
	}
	if err = os.Chmod(path, 0600); err != nil {
		return usageStat{}, err
	}
	return stat, nil
}

const foldID = "fold"
const foldGrace = 5 * time.Minute

var endedSessions = struct {
	sync.Mutex
	seen map[string]time.Time
}{seen: map[string]time.Time{}}

func foldKey(name string) string {
	return "fold " + name
}

func foldedFinal(seq map[string]int64, rows []usageRow, name string, when int64) bool {
	if when > seq[foldKey(name)] {
		return false
	}
	for _, row := range rows {
		if row.name == name && row.id != foldID && sessionWhen(row.id) == when {
			return false
		}
	}
	return true
}

func pendingFinals(dir, name string) (map[int64]bool, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "final", name))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrInvalid
	}
	out := make(map[int64]bool, len(entries))
	for _, entry := range entries {
		if when, ok := finalWhen(strings.TrimPrefix(entry.Name(), ".")); ok {
			out[when] = true
		}
	}
	return out, nil
}

func foldEndedSessions(dir, name string, live []usageRow, now time.Time) error {
	if !command.ValidID(name) {
		return ErrInvalid
	}
	alive := make(map[string]bool, len(live))
	for _, row := range live {
		alive[row.id] = true
	}
	var ended []string
	if err := viewUsage(dir, func(_ map[string]int64, rows []usageRow) {
		for _, row := range rows {
			if row.name == name && row.id != foldID && !alive[row.id] {
				ended = append(ended, row.id)
			}
		}
	}); err != nil {
		return err
	}
	endedSessions.Lock()
	prefix := name + " "
	current := make(map[string]bool, len(ended))
	ready := map[string]bool{}
	for _, id := range ended {
		key := prefix + id
		current[key] = true
		first, ok := endedSessions.seen[key]
		if !ok {
			endedSessions.seen[key] = now
			continue
		}
		if now.Sub(first) >= foldGrace {
			ready[id] = true
		}
	}
	for key := range endedSessions.seen {
		if strings.HasPrefix(key, prefix) && !current[key] {
			delete(endedSessions.seen, key)
		}
	}
	endedSessions.Unlock()
	if len(ready) == 0 {
		return nil
	}
	pending, err := pendingFinals(dir, name)
	if err != nil {
		return err
	}
	seq, rows, err := loadUsage(dir)
	if err != nil {
		return err
	}
	kept := rows[:0:0]
	fold := -1
	var folded []string
	mark := seq[foldKey(name)]
	var up, down int64
	for _, row := range rows {
		if row.name == name && row.id == foldID {
			fold = len(kept)
		}
		if row.name != name || !ready[row.id] || alive[row.id] || pending[sessionWhen(row.id)] {
			kept = append(kept, row)
			continue
		}
		if up, err = addUsage(up, row.upload); err != nil {
			return err
		}
		if down, err = addUsage(down, row.download); err != nil {
			return err
		}
		if when := sessionWhen(row.id); when > mark {
			mark = when
		}
		folded = append(folded, row.id)
	}
	if len(folded) == 0 {
		return nil
	}
	if fold < 0 {
		kept = append(kept, usageRow{name: name, id: foldID})
		fold = len(kept) - 1
	}
	if kept[fold].upload, err = addUsage(kept[fold].upload, up); err != nil {
		return err
	}
	if kept[fold].download, err = addUsage(kept[fold].download, down); err != nil {
		return err
	}
	seq[name]++
	if mark > 0 {
		seq[foldKey(name)] = mark
	}
	if err = saveUsage(dir, seq, kept); err != nil {
		return err
	}
	endedSessions.Lock()
	for _, id := range folded {
		delete(endedSessions.seen, prefix+id)
	}
	endedSessions.Unlock()
	return nil
}

const tcpUsageIDOffset int64 = 50000000

func offsetUsageRows(rows []usageRow, offset int64) []usageRow {
	if offset == 0 || len(rows) == 0 {
		return rows
	}
	out := make([]usageRow, len(rows))
	for i, row := range rows {
		out[i] = row
		if v, err := strconv.ParseInt(row.id, 10, 64); err == nil && v >= 0 {
			out[i].id = strconv.FormatInt(v+offset, 10)
		}
	}
	return out
}
