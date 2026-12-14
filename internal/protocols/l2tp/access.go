package l2tp

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"apadana.local/apadana/internal/platform/atomicfile"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const accessPolicyID = "11111111-1111-4111-8111-111111111111"
const accessMaxUnix int64 = 253402300799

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
	seq              int64
	life             string
}

func overConnectionCap(rows []usageRow, name string, cap *int64) bool {
	if cap == nil || *cap < 1 {
		return false
	}
	n := 0
	for _, row := range rows {
		if row.name == name {
			n++
		}
	}
	return int64(n) > *cap
}

func admissionFull(live int, cap *int64) bool {
	if cap == nil || *cap < 1 || live < 0 {
		return false
	}
	return int64(live) >= *cap
}

func publishConnectionCap(dir, name string, cap *int64) error {
	if !command.ValidLoginName(name) || cap != nil && *cap < 1 {
		return ErrInvalid
	}
	path := filepath.Join(dir, "caps", name)
	if cap == nil {
		err := os.Remove(path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		return ErrInvalid
	}
	body := []byte(strconv.FormatInt(*cap, 10) + "\n")
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "caps"), 0700); err != nil {
		return ErrInvalid
	}
	if err := atomicfile.Write(path, body, 0600); err != nil {
		return ErrInvalid
	}
	return os.Chmod(path, 0600)
}

func omitHeld(logins []Login, held []string) []Login {
	skip := make(map[string]bool, len(held))
	for _, name := range held {
		if command.ValidLoginName(name) {
			skip[name] = true
		}
	}
	out := make([]Login, 0, len(logins))
	for _, login := range logins {
		if !skip[login.Name] {
			out = append(out, login)
		}
	}
	return out
}

func projectCalls(rows []usageRow, name string, calls []usageRow) (int64, int64, []usageRow, error) {
	next, err := renewReused(rows, name, calls)
	if err != nil {
		return 0, 0, nil, err
	}
	if len(calls) == 0 {
		return projectRows(next, name, "1", 0, 0, false)
	}
	var up, down int64
	for _, call := range calls {
		up, down, next, err = projectRows(next, name, call.id, call.upload, call.download, true)
		if err != nil {
			return 0, 0, nil, fmt.Errorf("call %s at %d/%d: %w", call.id, call.upload, call.download, err)
		}
	}
	for _, call := range calls {
		if call.life == "" {
			continue
		}
		for i := range next {
			if next[i].name == name && next[i].id == call.id {
				next[i].life = call.life
			}
		}
	}
	return up, down, next, nil
}

func renewReused(rows []usageRow, name string, calls []usageRow) ([]usageRow, error) {
	lives := map[string]string{}
	for _, call := range calls {
		if call.life != "" {
			lives[call.id] = call.life
		}
	}
	reused := map[string]bool{}
	for _, row := range rows {
		if row.name != name || row.life == "" {
			continue
		}
		if life, ok := lives[row.id]; ok && life != row.life {
			reused[row.id] = true
		}
	}
	if len(reused) == 0 {
		return rows, nil
	}
	out := make([]usageRow, 0, len(rows)+1)
	fold := -1
	var up, down, seq int64
	for _, row := range rows {
		if row.name == name && row.seq > seq {
			seq = row.seq
		}
		if row.name == name && row.id == foldID {
			fold = len(out)
		}
		if row.name == name && reused[row.id] {
			var err error
			if up, err = addUsage(up, row.upload); err != nil {
				return nil, err
			}
			if down, err = addUsage(down, row.download); err != nil {
				return nil, err
			}
			continue
		}
		out = append(out, row)
	}
	if fold < 0 {
		out = append(out, usageRow{name: name, id: foldID, seq: max(seq, 1)})
		fold = len(out) - 1
	}
	var err error
	if out[fold].upload, err = addUsage(out[fold].upload, up); err != nil {
		return nil, err
	}
	if out[fold].download, err = addUsage(out[fold].download, down); err != nil {
		return nil, err
	}
	return out, nil
}

func projectRows(rows []usageRow, name, id string, upload, download int64, live bool) (int64, int64, []usageRow, error) {
	if !command.ValidLoginName(name) || live && (!canonicalID(id) || upload < 0 || download < 0) {
		return 0, 0, nil, ErrInvalid
	}
	out := append([]usageRow(nil), rows...)
	found := false
	for i := range out {
		if out[i].name != name || out[i].id != id {
			continue
		}
		if live {
			out[i].upload, out[i].download = max(out[i].upload, upload), max(out[i].download, download)
		}
		found = true
	}
	if live && !found {
		if len(out) >= 1<<17 {
			return 0, 0, nil, ErrInvalid
		}
		out = append(out, usageRow{name: name, id: id, upload: upload, download: download})
	}
	var up, down int64
	for _, row := range out {
		if row.name != name {
			continue
		}
		var err error
		if up, err = addUsage(up, row.upload); err != nil {
			return 0, 0, nil, err
		}
		if down, err = addUsage(down, row.download); err != nil {
			return 0, 0, nil, err
		}
	}
	return up, down, out, nil
}

func readHeld(dir string) ([]string, error) {
	path := filepath.Join(dir, "held")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 16<<20 {
		return nil, ErrInvalid
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrInvalid
	}
	var names []string
	for _, line := range bytes.Split(body, []byte{'\n'}) {
		name := strings.TrimSpace(string(line))
		if name == "" {
			continue
		}
		if !command.ValidLoginName(name) {
			return nil, ErrInvalid
		}
		names = append(names, name)
	}
	return names, nil
}

func holdName(dir, name string) error {
	if !command.ValidLoginName(name) {
		return ErrInvalid
	}
	names, err := readHeld(dir)
	if err != nil {
		return err
	}
	for _, held := range names {
		if held == name {
			return nil
		}
	}
	names = append(names, name)
	return writeHeld(dir, names)
}

func releaseName(dir, name string) error {
	if !command.ValidLoginName(name) {
		return ErrInvalid
	}
	names, err := readHeld(dir)
	if err != nil || len(names) == 0 {
		return err
	}
	if !slices.Contains(names, name) {
		return nil
	}
	kept := names[:0]
	for _, held := range names {
		if held != name {
			kept = append(kept, held)
		}
	}
	return writeHeld(dir, kept)
}

func writeHeld(dir string, names []string) error {
	path := filepath.Join(dir, "held")
	info, err := os.Lstat(path)
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return ErrInvalid
	}
	if len(names) == 0 {
		if os.IsNotExist(err) {
			return nil
		}
		return os.Remove(path)
	}
	var body bytes.Buffer
	for _, name := range names {
		if !command.ValidLoginName(name) {
			return ErrInvalid
		}
		body.WriteString(name)
		body.WriteByte('\n')
	}
	return atomicfile.Write(path, body.Bytes(), 0600)
}

type usageCache struct {
	mu    sync.Mutex
	path  string
	ino   uint64
	size  int64
	mtime int64
	rows  []usageRow
	ok    bool
}

var parsedUsage usageCache

func loadUsage(dir string) ([]usageRow, error) {
	path := filepath.Join(dir, "usage")
	parsedUsage.mu.Lock()
	defer parsedUsage.mu.Unlock()
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 32<<20 {
		return nil, ErrInvalid
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, ErrInvalid
	}
	c := &parsedUsage
	if c.ok && c.path == path && c.ino == stat.Ino && c.size == info.Size() && c.mtime == info.ModTime().UnixNano() {
		return slices.Clone(c.rows), nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrInvalid
	}
	rows, err := parseUsage(body)
	if err != nil {
		c.ok, c.rows = false, nil
		return nil, err
	}
	again, err := os.Lstat(path)
	if err != nil {
		return nil, ErrInvalid
	}
	if now, ok := again.Sys().(*syscall.Stat_t); ok && now.Ino == stat.Ino && again.Size() == info.Size() && again.ModTime().Equal(info.ModTime()) && int64(len(body)) == info.Size() {
		c.path, c.ino, c.size, c.mtime, c.rows, c.ok = path, stat.Ino, info.Size(), info.ModTime().UnixNano(), rows, true
	}
	return slices.Clone(rows), nil
}

func parseUsage(body []byte) ([]usageRow, error) {
	var rows []usageRow
	for _, line := range bytes.Split(body, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		fields := strings.Split(string(line), " ")
		if len(fields) < 5 || len(fields) >= 6 && !validLife(fields[5]) || !command.ValidLoginName(fields[0]) || !canonicalID(fields[1]) && fields[1] != foldID {
			return nil, ErrInvalid
		}
		life := ""
		if len(fields) >= 6 {
			life = fields[5]
		}
		upload, upErr := strconv.ParseInt(fields[2], 10, 64)
		download, downErr := strconv.ParseInt(fields[3], 10, 64)
		seq, seqErr := strconv.ParseInt(fields[4], 10, 64)
		if upErr != nil || downErr != nil || seqErr != nil || upload < 0 || download < 0 || seq < 1 {
			return nil, ErrInvalid
		}
		rows = append(rows, usageRow{name: fields[0], id: fields[1], upload: upload, download: download, seq: seq, life: life})
	}
	return rows, nil
}

func storeUsage(dir, name string, rows, next []usageRow) (accounting.Sample, error) {
	seq := int64(0)
	seen := false
	for _, row := range next {
		if row.name != name {
			continue
		}
		seen = true
		if row.seq > seq {
			seq = row.seq
		}
	}
	if seen && slices.Equal(rows, next) {
		return usageSample(name, next)
	}
	seq++
	if !seen {
		next = append(next, usageRow{name: name, id: "1", seq: seq})
	}
	for i := range next {
		if next[i].name == name {
			next[i].seq = seq
		}
	}
	if err := saveUsage(dir, next); err != nil {
		return accounting.Sample{}, fmt.Errorf("save usage: %w", err)
	}
	return usageSample(name, next)
}

func saveUsage(dir string, rows []usageRow) error {
	path := filepath.Join(dir, "usage")
	info, err := os.Lstat(path)
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return ErrInvalid
	}
	var body bytes.Buffer
	for _, row := range rows {
		if !command.ValidLoginName(row.name) || !canonicalID(row.id) && row.id != foldID || row.upload < 0 || row.download < 0 || row.seq < 1 || row.life != "" && !validLife(row.life) {
			return ErrInvalid
		}
		body.WriteString(row.name)
		body.WriteByte(' ')
		body.WriteString(row.id)
		body.WriteByte(' ')
		body.WriteString(strconv.FormatInt(row.upload, 10))
		body.WriteByte(' ')
		body.WriteString(strconv.FormatInt(row.download, 10))
		body.WriteByte(' ')
		body.WriteString(strconv.FormatInt(row.seq, 10))
		if row.life != "" {
			body.WriteByte(' ')
			body.WriteString(row.life)
		}
		body.WriteByte('\n')
	}
	parsedUsage.mu.Lock()
	defer parsedUsage.mu.Unlock()
	parsedUsage.ok, parsedUsage.rows = false, nil
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, body.Bytes(), 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	written, err := os.Lstat(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	stat, ok := written.Sys().(*syscall.Stat_t)
	if !ok {
		_ = os.Remove(tmp)
		return ErrInvalid
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	c := &parsedUsage
	c.path, c.ino, c.size, c.mtime, c.rows, c.ok = path, stat.Ino, written.Size(), written.ModTime().UnixNano(), slices.Clone(rows), true
	return nil
}

func usageSample(name string, rows []usageRow) (accounting.Sample, error) {
	seq := int64(1)
	var up, down int64
	seen := false
	for _, row := range rows {
		if row.name != name {
			continue
		}
		seen = true
		if row.seq > seq {
			seq = row.seq
		}
		var err error
		if up, err = addUsage(up, row.upload); err != nil {
			return accounting.Sample{}, err
		}
		if down, err = addUsage(down, row.download); err != nil {
			return accounting.Sample{}, err
		}
	}
	if !seen {
		return accounting.Sample{}, ErrInvalid
	}
	return accounting.Sample{Lifetime: name, Sequence: seq, UploadBytes: up, DownloadBytes: down}, nil
}

func validLife(life string) bool {
	if len(life) < 3 || len(life) > 64 || life[0] < '1' || life[0] > '9' {
		return false
	}
	for i := 0; i < len(life); i++ {
		c := life[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && c != '-' {
			return false
		}
	}
	return true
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

func absorbL2TPFinal(dir, name string) error {
	if !command.ValidLoginName(name) {
		return ErrInvalid
	}
	path := filepath.Join(dir, "final", name)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return ErrInvalid
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if err = absorbFinalFile(dir, name, filepath.Join(path, entry.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return ErrInvalid
	}
	return absorbFinalFile(dir, name, path)
}

func parseFinal(body []byte) (string, int64, int64, bool) {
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

func absorbFinalFile(dir, name, path string) error {
	if strings.HasPrefix(filepath.Base(path), ".") {
		if info, err := os.Lstat(path); err == nil && time.Since(info.ModTime()) > time.Minute {
			return os.Remove(path)
		}
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return ErrInvalid
	}
	id, upload, download, ok := parseFinal(body)
	if !ok {
		if info, statErr := os.Lstat(path); statErr == nil && time.Since(info.ModTime()) < 10*time.Second {
			return nil
		}
		return os.Remove(path)
	}
	rows, err := loadUsage(dir)
	if err != nil {
		return err
	}
	found := false
	seq := int64(1)
	for i := range rows {
		if rows[i].name != name {
			continue
		}
		if rows[i].seq > seq {
			seq = rows[i].seq
		}
		if rows[i].id != id {
			continue
		}
		rows[i].upload = max(rows[i].upload, upload)
		rows[i].download = max(rows[i].download, download)
		found = true
	}
	if !found {
		rows = append(rows, usageRow{name: name, id: id, upload: upload, download: download, seq: seq})
	}
	if err = saveUsage(dir, rows); err != nil {
		return err
	}
	return os.Remove(path)
}

func addUsage(a, b int64) (int64, error) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, ErrInvalid
	}
	return a + b, nil
}
