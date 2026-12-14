package sessionview

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

const (
	Directory = "/var/lib/apadana/api/sessions"

	LivePath = "/var/lib/apadana/l2tp/panel-live"
	liveName = "live"
	stopName = "stop"

	Fresh    = 20 * time.Second
	StopKeep = 10 * time.Minute
)

type Row struct {
	Protocol  string
	ID        string
	Subject   string
	IP        string
	Up        int64
	Down      int64
	Connected int64
}

func WireGuardID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

func Format(rows []Row) string {
	var b strings.Builder
	for _, row := range rows {
		if !valid(row) {
			continue
		}
		ip := row.IP
		if ip == "" {
			ip = "-"
		}
		b.WriteString(row.Protocol)
		b.WriteByte(' ')
		b.WriteString(row.ID)
		b.WriteByte(' ')
		b.WriteString(row.Subject)
		b.WriteByte(' ')
		b.WriteString(ip)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(row.Up, 10))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(row.Down, 10))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(row.Connected, 10))
		b.WriteByte('\n')
	}
	return b.String()
}

func Parse(text string) []Row {
	var out []Row
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 7 {
			continue
		}
		up, upErr := strconv.ParseInt(fields[4], 10, 64)
		down, downErr := strconv.ParseInt(fields[5], 10, 64)
		connected, connErr := strconv.ParseInt(fields[6], 10, 64)
		if upErr != nil || downErr != nil || connErr != nil {
			continue
		}
		ip := fields[3]
		if ip == "-" {
			ip = ""
		}
		row := Row{Protocol: fields[0], ID: fields[1], Subject: fields[2], IP: ip, Up: up, Down: down, Connected: connected}
		if valid(row) {
			out = append(out, row)
		}
	}
	return out
}

func Read(dir string, now time.Time) []Row {
	rows, fresh := readFile(filepath.Join(dir, liveName), now)
	if !fresh {
		return nil
	}
	return rows
}

func ReadLive(now time.Time) ([]Row, bool) {
	return readFile(LivePath, now)
}

func readFile(path string, now time.Time) ([]Row, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) > Fresh {
		return nil, false
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > 64<<20 {
		return nil, false
	}
	rows := Parse(string(body))
	if rows == nil {
		rows = []Row{}
	}
	return rows, true
}

func Publish(path string, body []byte) error {
	if path == "" || filepath.Base(path) == "" || len(body) > 64<<20 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return os.ErrInvalid
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return os.Chmod(path, 0644)
}

func AppendStop(dir, protocol, id string) error {
	if !knownProtocol(protocol) || !validID(id) {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(dir, stopName), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err = lockFile(file); err != nil {
		return err
	}
	defer unlockFile(file)
	body, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil {
		return err
	}
	now := time.Now()
	var b strings.Builder
	for _, line := range strings.Split(string(body), "\n") {
		stamp, ok := StopStamp(line)
		if ok && now.Sub(stamp) < StopKeep && stamp.Sub(now) < StopKeep {
			b.WriteString(strings.TrimSpace(line))
			b.WriteByte('\n')
		}
	}
	b.WriteString(protocol + " " + id + " " + strconv.FormatInt(now.UnixNano(), 16) + "\n")
	if err = file.Truncate(0); err != nil {
		return err
	}
	_, err = file.WriteAt([]byte(b.String()), 0)
	return err
}

func StopStamp(line string) (time.Time, bool) {
	fields := strings.Fields(line)
	if len(fields) != 3 || !knownProtocol(fields[0]) || !validID(fields[1]) || !validID(fields[2]) || len(fields[2]) > 16 {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(fields[2], 16, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(0, n), true
}

func knownProtocol(protocol string) bool {
	switch protocol {
	case "openvpn", "anyconnect", "l2tp_ipsec", "wireguard":
		return true
	default:
		return false
	}
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func valid(row Row) bool {
	if !knownProtocol(row.Protocol) || !validID(row.ID) || row.Up < 0 || row.Down < 0 || row.Connected < 0 {
		return false
	}
	if strings.ContainsAny(row.IP, " \t\r\n") {
		return false
	}
	if row.Protocol == "openvpn" {
		return command.ValidID(row.Subject)
	}
	return command.ValidLoginName(row.Subject)
}
