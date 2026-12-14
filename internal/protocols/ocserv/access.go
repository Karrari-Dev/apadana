package ocserv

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

	"apadana.local/apadana/internal/platform/atomicfile"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const accessPolicyID = "11111111-1111-4111-8111-111111111111"
const accessMaxUnix int64 = 253402300799

type Limiter interface {
	EnforceLimit(name string, limit Limit) (accounting.Sample, bool, error)
}

type Limit struct {
	Volume, Connections                                    *int64
	Deadline, Now                                          int64
	OtherUpload, OtherDownload                             int64
	CutoffUpload, CutoffDownload, LateUpload, LateDownload *int64
}

func LimitClosed(limit Limit, upload, download int64) (bool, error) {
	if upload < 0 || download < 0 || limit.Now < 0 || limit.Now > accessMaxUnix || limit.Deadline < 0 || limit.Deadline > accessMaxUnix {
		return false, ErrInvalid
	}
	up, err := addUsage(upload, limit.OtherUpload)
	if err != nil {
		return false, err
	}
	down, err := addUsage(download, limit.OtherDownload)
	if err != nil {
		return false, err
	}
	if limit.CutoffUpload != nil || limit.CutoffDownload != nil || limit.LateUpload != nil || limit.LateDownload != nil {
		if limit.CutoffUpload == nil || limit.CutoffDownload == nil || limit.LateUpload == nil || limit.LateDownload == nil {
			return false, ErrInvalid
		}
		excludedUp, err := addUsage(*limit.CutoffUpload, *limit.LateUpload)
		if err != nil {
			return false, err
		}
		excludedDown, err := addUsage(*limit.CutoffDownload, *limit.LateDownload)
		if err != nil {
			return false, err
		}
		period, err := accounting.PeriodUsage(accounting.Credit{UploadBytes: up, DownloadBytes: down}, accounting.Credit{UploadBytes: excludedUp, DownloadBytes: excludedDown})
		if err != nil {
			return false, nil
		}
		up, down = period.UploadBytes, period.DownloadBytes
	}
	snapshot, err := wgpolicy.New(wgpolicy.Spec{
		Version: wgpolicy.Version, UserID: accessPolicyID, NodeID: accessPolicyID, ResourceID: accessPolicyID,
		Lifetime: accessPolicyID, MeterEpoch: accessPolicyID, Generation: 1, Revision: 1,
		VolumeBytes: limit.Volume, ConnectionMode: "unlimited", ExpiryMode: "none",
	})
	if err != nil {
		return false, ErrInvalid
	}
	reached, err := snapshot.QuotaReached(up, down)
	if err != nil {
		return false, ErrInvalid
	}
	if reached || limit.Deadline > 0 && limit.Now >= limit.Deadline {
		return true, nil
	}
	return false, nil
}

type usageRow struct {
	name, id         string
	upload, download int64
}

func holdClient(dir, name string) error {
	if !privateDir(dir) || !command.ValidLoginName(name) {
		return ErrInvalid
	}
	path := filepath.Join(dir, "held")
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return ErrInvalid
	}
	if lineHeld(body, name) {
		return nil
	}
	if len(body) > 0 && body[len(body)-1] != '\n' {
		body = append(body, '\n')
	}
	body = append(body, name...)
	body = append(body, '\n')
	return atomicfile.Write(path, body, 0600)
}

func releaseClient(dir, name string) error {
	if !privateDir(dir) || !command.ValidLoginName(name) {
		return ErrInvalid
	}
	path := filepath.Join(dir, "held")
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrInvalid
	}
	kept := make([]byte, 0, len(body))
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" || line == name {
			continue
		}
		if !command.ValidLoginName(line) {
			return ErrInvalid
		}
		kept = append(kept, line...)
		kept = append(kept, '\n')
	}
	return atomicfile.Write(path, kept, 0600)
}

func clientHeld(dir, name string) (bool, error) {
	if !privateDir(dir) || !command.ValidLoginName(name) {
		return false, ErrInvalid
	}
	body, err := os.ReadFile(filepath.Join(dir, "held"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, ErrInvalid
	}
	return lineHeld(body, name), nil
}

func lineHeld(body []byte, name string) bool {
	for _, line := range strings.Split(string(body), "\n") {
		if line == name {
			return true
		}
	}
	return false
}

func privateDir(dir string) bool {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") {
		return false
	}
	if !reservedDirectory(dir) {
		return true
	}
	return preparedProduct(dir)
}

func preparedProduct(dir string) bool {
	clean := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	if clean != "/var/lib/apadana/ocserv" {
		return false
	}
	info, err := os.Lstat(filepath.Join(dir, "ocserv.conf"))
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func commitUsage(dir, name string, live []usageRow) (accounting.Sample, error) {
	if !privateDir(dir) || !command.ValidLoginName(name) {
		return accounting.Sample{}, ErrInvalid
	}
	seq, rows, err := loadUsage(dir)
	if err != nil {
		return accounting.Sample{}, err
	}
	before := slices.Clone(rows)
	replaced := map[string]bool{}
	for _, item := range live {
		if item.name != name || !canonicalID(item.id) || item.upload < 0 || item.download < 0 {
			return accounting.Sample{}, ErrInvalid
		}
		found := false
		for i := range rows {
			if rows[i].name != name || rows[i].id != item.id {
				continue
			}
			if item.upload < rows[i].upload || item.download < rows[i].download {
				if rows, err = addToFold(rows, name, rows[i].upload, rows[i].download); err != nil {
					return accounting.Sample{}, err
				}
			}
			rows[i].upload, rows[i].download = item.upload, item.download
			found = true
			replaced[item.id] = true
		}
		if !found {
			if len(rows) == 1<<17 {
				return accounting.Sample{}, ErrInvalid
			}
			rows = append(rows, item)
			replaced[item.id] = true
		}
	}
	if len(live) == 0 {
		seen := false
		for _, row := range rows {
			if row.name == name {
				seen = true
				break
			}
		}
		if !seen {
			rows = append(rows, usageRow{name: name, id: "1"})
		}
	}
	if seq[name] > 0 && slices.Equal(before, rows) {
		return usageSample(name, seq[name], rows)
	}
	seq[name]++
	if err = saveUsage(dir, seq, rows); err != nil {
		return accounting.Sample{}, err
	}
	return usageSample(name, seq[name], rows)
}

func addToFold(rows []usageRow, name string, upload, download int64) ([]usageRow, error) {
	for i := range rows {
		if rows[i].name != name || rows[i].id != foldID {
			continue
		}
		var err error
		if rows[i].upload, err = addUsage(rows[i].upload, upload); err != nil {
			return nil, err
		}
		if rows[i].download, err = addUsage(rows[i].download, download); err != nil {
			return nil, err
		}
		return rows, nil
	}
	if len(rows) == 1<<17 {
		return nil, ErrInvalid
	}
	return append(rows, usageRow{name: name, id: foldID, upload: upload, download: download}), nil
}

func StoredTotals(dir string) ([]accounting.Sample, error) {
	seq, rows, err := loadUsage(dir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []accounting.Sample
	for _, row := range rows {
		if seen[row.name] {
			continue
		}
		seen[row.name] = true
		sample, sampleErr := usageSample(row.name, seq[row.name], rows)
		if sampleErr != nil || (sample.UploadBytes == 0 && sample.DownloadBytes == 0) {
			continue
		}
		out = append(out, sample)
	}
	return out, nil
}

func recordedSample(dir, name string) (accounting.Sample, bool, error) {
	if !privateDir(dir) || !command.ValidLoginName(name) {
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

func projectUsage(dir, name string, live []usageRow) (int64, int64, error) {
	var rows []usageRow
	err := viewUsage(dir, func(_ map[string]int64, cached []usageRow) { rows = cached })
	if err != nil {
		return 0, 0, err
	}
	replaced := map[string]bool{}
	var totalUp, totalDown int64
	add := func(upload, download int64) error {
		var addErr error
		totalUp, addErr = addUsage(totalUp, upload)
		if addErr != nil {
			return addErr
		}
		totalDown, addErr = addUsage(totalDown, download)
		return addErr
	}
	for _, row := range rows {
		if row.name != name {
			continue
		}
		upload, download := row.upload, row.download
		for _, item := range live {
			if item.id != row.id || item.name != name {
				continue
			}
			if item.upload < row.upload || item.download < row.download {
				if err = add(row.upload, row.download); err != nil {
					return 0, 0, err
				}
			}
			upload, download = item.upload, item.download
			replaced[item.id] = true
		}
		if err = add(upload, download); err != nil {
			return 0, 0, err
		}
	}
	for _, item := range live {
		if replaced[item.id] || item.name != name {
			continue
		}
		if err = add(item.upload, item.download); err != nil {
			return 0, 0, err
		}
	}
	return totalUp, totalDown, nil
}

func usageSample(name string, seq int64, rows []usageRow) (accounting.Sample, error) {
	if !command.ValidLoginName(name) || seq < 1 {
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
		fields := strings.Split(line, " ")
		if len(fields) < 2 {
			return nil, nil, ErrInvalid
		}
		switch fields[0] {
		case "seq":
			if len(fields) != 3 || !command.ValidLoginName(fields[1]) || seq[fields[1]] != 0 {
				return nil, nil, ErrInvalid
			}
			value, conv := parseCounter(fields[2])
			if conv != nil || value < 1 {
				return nil, nil, ErrInvalid
			}
			seq[fields[1]] = value
		case "id":
			if len(fields) != 5 || !command.ValidLoginName(fields[1]) || !canonicalID(fields[2]) && fields[2] != foldID || seen[fields[1]+" "+fields[2]] {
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
			seen[fields[1]+" "+fields[2]] = true
			rows = append(rows, usageRow{name: fields[1], id: fields[2], upload: upload, download: download})
		default:
			return nil, nil, ErrInvalid
		}
	}
	return seq, rows, nil
}

func saveUsage(dir string, seq map[string]int64, rows []usageRow) error {
	var body strings.Builder
	body.WriteString("1\n")
	for name, value := range seq {
		if !command.ValidLoginName(name) || value < 1 {
			return ErrInvalid
		}
		body.WriteString("seq ")
		body.WriteString(name)
		body.WriteByte(' ')
		body.WriteString(strconv.FormatInt(value, 10))
		body.WriteByte('\n')
	}
	for _, row := range rows {
		if !command.ValidLoginName(row.name) || !canonicalID(row.id) && row.id != foldID || row.upload < 0 || row.download < 0 {
			return ErrInvalid
		}
		body.WriteString("id ")
		body.WriteString(row.name)
		body.WriteByte(' ')
		body.WriteString(row.id)
		body.WriteByte(' ')
		body.WriteString(strconv.FormatInt(row.upload, 10))
		body.WriteByte(' ')
		body.WriteString(strconv.FormatInt(row.download, 10))
		body.WriteByte('\n')
	}
	path := filepath.Join(dir, "usage")
	tmp := path + ".tmp"
	parsedUsage.mu.Lock()
	defer parsedUsage.mu.Unlock()
	parsedUsage.seq, parsedUsage.rows = nil, nil
	if err := os.WriteFile(tmp, []byte(body.String()), 0600); err != nil {
		return ErrInvalid
	}
	info, err := os.Stat(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return ErrInvalid
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = os.Remove(tmp)
		return ErrInvalid
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return ErrInvalid
	}
	c := &parsedUsage
	c.path, c.ino, c.size, c.mtime, c.seq, c.rows = path, stat.Ino, info.Size(), info.ModTime().UnixNano(), maps.Clone(seq), slices.Clone(rows)
	return nil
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

func absorbOcservFinal(dir, name string, live []usageRow) error {
	if !privateDir(dir) || !command.ValidLoginName(name) {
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
		if strings.HasPrefix(entry.Name(), ".") || !entry.Type().IsRegular() {
			continue
		}
		if err = absorbOcservSession(dir, filepath.Join(folder, entry.Name()), name, live); err != nil {
			return err
		}
	}
	return nil
}

func absorbOcservSession(dir, path, name string, live []usageRow) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return ErrInvalid
	}
	id, upload, download, ok := finalTriple(body)
	if !ok || id != filepath.Base(path) {
		return os.Remove(path)
	}
	for _, row := range live {
		if row.name == name && row.id == id {
			return nil
		}
	}
	_, rows, err := loadUsage(dir)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.name == name && row.id == id && (upload < row.upload || download < row.download) {
			return os.Remove(path)
		}
	}
	if _, err = commitUsage(dir, name, []usageRow{{name: name, id: id, upload: upload, download: download}}); err != nil {
		return err
	}
	return os.Remove(path)
}

func finalTriple(body []byte) (string, int64, int64, bool) {
	fields := strings.Fields(string(body))
	if len(fields) != 3 || !canonicalID(fields[0]) {
		return "", 0, 0, false
	}
	upload, upErr := strconv.ParseInt(fields[1], 10, 64)
	download, downErr := strconv.ParseInt(fields[2], 10, 64)
	if upErr != nil || downErr != nil || upload < 0 || download < 0 || strconv.FormatInt(upload, 10) != fields[1] || strconv.FormatInt(download, 10) != fields[2] {
		return "", 0, 0, false
	}
	return fields[0], upload, download, true
}

func addUsage(a, b int64) (int64, error) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, ErrInvalid
	}
	return a + b, nil
}
