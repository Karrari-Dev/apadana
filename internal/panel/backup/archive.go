package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	MaxUploadBytes  int64 = 500 << 20
	MaxExtractBytes int64 = 5 << 30
	Retention             = 14 * 24 * time.Hour
)

var (
	ErrArchive = errors.New("invalid backup")
	ErrBusy    = errors.New("backup busy")
	ErrFailed  = errors.New("backup failed")
	ErrSSL     = errors.New("backup ssl")
)

var identityRoots = []string{
	"var/lib/apadana/openvpn",
	"var/lib/apadana/wireguard",
	"var/lib/apadana/ocserv",
	"var/lib/apadana/l2tp",
	"var/lib/apadana/api/ssl",
	"etc/ppp/chap-secrets",
	"etc/ipsec.conf",
	"etc/ipsec.secrets",
	"etc/strongswan.d/charon/zz-apadana.conf",
	"etc/apadana",
	"var/lib/apadana/install",
}

func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" + hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16]), nil
}

func ParseCommand(body string) (op, job, source, archive string, ok bool) {
	parts := strings.Split(body, ":")
	if len(parts) == 2 && parts[0] == "create" && ValidID(parts[1]) {
		return "create", parts[1], "", parts[1], true
	}
	if len(parts) == 2 && (parts[0] == "commit" || parts[0] == "rollback" || parts[0] == "restart") && ValidID(parts[1]) {
		return parts[0], parts[1], "", "", true
	}
	if len(parts) == 4 && parts[0] == "restore" && (parts[1] == "stored" || parts[1] == "upload") && ValidID(parts[2]) && ValidID(parts[3]) {
		return "restore", parts[2], parts[1], parts[3], true
	}
	return "", "", "", "", false
}

func ValidID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func QueueDir(runtime string) string {
	return filepath.Join(runtime, "backup-queue")
}

func OutputDir(runtime string) string {
	return filepath.Join(filepath.Dir(runtime), "l2tp", "backup-out")
}

func outputTree(name string) bool {
	rel := path.Clean(strings.TrimPrefix(name, "/"))
	const out = "var/lib/apadana/l2tp/backup-out"
	return rel == out || strings.HasPrefix(rel, out+"/")
}

func validSSLSymlink(rel, target string) bool {
	const root = "var/lib/apadana/api/ssl"
	if !strings.HasPrefix(rel, root+"/") || target == "" || strings.ContainsAny(target, "\x00\\") || strings.HasPrefix(target, "/") || filepath.IsAbs(target) {
		return false
	}
	resolved := path.Clean(path.Join(path.Dir(rel), target))
	return strings.HasPrefix(resolved, root+"/") && resolved != root
}

func AllowedIdentity(name string) bool {
	clean := path.Clean("/" + name)
	if clean == "/" || strings.HasPrefix(clean, "/../") || clean == "/.." {
		return false
	}
	rel := strings.TrimPrefix(clean, "/")
	for _, root := range identityRoots {
		if rel == root || strings.HasPrefix(rel, root+"/") {
			return true
		}
	}
	return false
}

func ModeFor(rel string, dir bool) os.FileMode {
	rel = path.Clean(strings.TrimPrefix(rel, "/"))
	base := path.Base(rel)
	if rel == "etc/apadana" || strings.HasPrefix(rel, "etc/apadana/") {
		if dir {
			if rel == "etc/apadana" {
				return 0o755
			}
			return 0o750
		}
		switch base {
		case "postgresql.conf", "postgresql-pg_hba.conf", "postgresql-pg_ident.conf":
			return 0o644
		default:
			return 0o600
		}
	}
	if rel == "var/lib/apadana/install" || strings.HasPrefix(rel, "var/lib/apadana/install/") {
		if dir {
			return 0o700
		}
		return 0o600
	}
	if dir {
		if rel == "var/lib/apadana/l2tp" {
			return 0o2750
		}
		if rel == "var/lib/apadana/api/ssl" || strings.HasPrefix(rel, "var/lib/apadana/api/ssl/") {
			return 0o700
		}
		return 0o750
	}
	switch base {
	case "session-up", "session-down", "connect", "disconnect":
		return 0o700
	case "fullchain.pem":
		return 0o644
	case "privkey.pem", "server.key", "server-key.pem", "ca-key.pem":
		return 0o600
	}
	if strings.Contains(base, "key") || strings.Contains(base, "secret") || strings.HasSuffix(base, ".secrets") {
		return 0o600
	}
	return 0o640
}

func restoreMode(rel string, mode os.FileMode, dir bool) os.FileMode {
	mode &= 0o777
	if mode == 0 {
		if dir {
			return 0o700
		}
		return 0o600
	}
	if dir {
		return mode
	}
	base := path.Base(rel)
	if strings.HasPrefix(rel, "etc/apadana/") {
		switch base {
		case "postgresql.conf", "postgresql-pg_hba.conf", "postgresql-pg_ident.conf":
			return mode
		default:
			if mode&0o077 != 0 {
				return 0o600
			}
			return mode
		}
	}
	if strings.HasPrefix(rel, "var/lib/apadana/install/") && mode&0o077 != 0 {
		return 0o600
	}
	private := base == "privkey.pem" || base == "server.key" || base == "server-key.pem" || base == "ca-key.pem" || strings.Contains(base, "key") || strings.Contains(base, "secret") || strings.HasSuffix(base, ".secrets")
	if private && mode&0o077 != 0 {
		return 0o600
	}
	return mode
}

func ApplyModes(root string) error {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrArchive
	}
	return filepath.Walk(root, func(name string, info os.FileInfo, err error) error {
		if err != nil || name == root {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrArchive
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return ErrArchive
		}
		return os.Chmod(name, ModeFor(filepath.ToSlash(rel), info.IsDir()))
	})
}

func SafeExtract(r io.Reader, dest string, max int64) error {
	info, err := os.Lstat(dest)
	if err != nil || !info.IsDir() {
		return ErrArchive
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return ErrArchive
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var used int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrArchive
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			return ErrArchive
		}
		if hdr.Size < 0 || hdr.Size > max-used {
			return ErrArchive
		}
		rel, ok := safeRel(hdr.Name)
		if !ok {
			return ErrArchive
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		if !inside(dest, target) {
			return ErrArchive
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return ErrArchive
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return ErrArchive
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return ErrArchive
		}
		n, err := io.Copy(f, io.LimitReader(tr, hdr.Size))
		closeErr := f.Close()
		if err != nil || closeErr != nil || n != hdr.Size {
			return ErrArchive
		}
		used += n
	}
}

func WriteSums(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ErrArchive
	}
	var lines []string
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "SHA256SUMS" {
			continue
		}
		sum, err := fileSum(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		lines = append(lines, sum+"  "+entry.Name())
	}
	body := strings.Join(lines, "\n")
	if body != "" {
		body += "\n"
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(body), 0o600)
}

func VerifyDir(dir string) error {
	for _, name := range []string{"database.sql.gz", "apadana.env", "SHA256SUMS"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return ErrArchive
		}
	}
	dump := filepath.Join(dir, "database.sql.gz")
	f, err := os.Open(dump)
	if err != nil {
		return ErrArchive
	}
	magic := make([]byte, 2)
	_, err = io.ReadFull(f, magic)
	_ = f.Close()
	if err != nil || !bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		return ErrArchive
	}
	if err := readGzip(dump); err != nil {
		return ErrArchive
	}
	raw, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return ErrArchive
	}
	covered := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 || len(parts[0]) != 64 {
			return ErrArchive
		}
		if _, err := hex.DecodeString(parts[0]); err != nil {
			return ErrArchive
		}
		name := strings.TrimPrefix(strings.TrimSpace(parts[1]), "*")
		if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") || name == "SHA256SUMS" {
			return ErrArchive
		}
		sum, err := fileSum(filepath.Join(dir, name))
		if err != nil || !strings.EqualFold(sum, parts[0]) {
			return ErrArchive
		}
		covered[name] = true
	}
	for _, name := range []string{"database.sql.gz", "apadana.env"} {
		if !covered[name] {
			return ErrArchive
		}
	}
	return nil
}

func PackDir(dir, archive string) error {
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ErrFailed
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(archive)
		}
	}()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	entries, err := os.ReadDir(dir)
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = f.Close()
		return ErrFailed
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return ErrFailed
		}
		hdr := &tar.Header{Name: entry.Name(), Mode: 0o600, Size: int64(len(body)), ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil || writeAll(tw, body) != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return ErrFailed
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return ErrFailed
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return ErrFailed
	}
	if err := f.Close(); err != nil {
		return ErrFailed
	}
	ok = true
	return nil
}

func Retain(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	cutoff := now.Add(-Retention)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
	return nil
}

func safeRel(name string) (string, bool) {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "\x00") {
		return "", false
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func inside(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func fileSum(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", ErrArchive
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", ErrArchive
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readGzip(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	_, err = io.Copy(io.Discard, gz)
	return err
}

func writeAll(w io.Writer, body []byte) error {
	_, err := w.Write(body)
	return err
}

func isTransientIdentity(rel string) bool {
	base := strings.ToLower(path.Base(strings.TrimSuffix(rel, "/")))
	return strings.HasSuffix(base, ".pid") || strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, ".log")
}

func adaptHostConfig(rel string, body, existing []byte) []byte {
	if len(existing) == 0 {
		return body
	}
	switch path.Clean(strings.TrimPrefix(rel, "/")) {
	case "etc/apadana/local-node.json":
		return adaptLocalNodeConfig(body, existing)
	case "etc/apadana/network.json":
		return adaptNetworkConfig(body, existing)
	case "etc/apadana/panel-api.json":
		return adaptPanelAPIConfig(body, existing)
	default:
		return body
	}
}

func adaptLocalNodeConfig(body, existing []byte) []byte {
	var restored, current map[string]any
	if json.Unmarshal(body, &restored) != nil || json.Unmarshal(existing, &current) != nil {
		return body
	}
	changed := false
	for _, key := range []string{"api_uid", "api_gid"} {
		if v, ok := current[key]; ok && restored[key] != v {
			restored[key] = v
			changed = true
		}
	}
	if s, ok := current["socket_path"].(string); ok && strings.TrimSpace(s) != "" && restored["socket_path"] != s {
		restored["socket_path"] = s
		changed = true
	}
	if !changed {
		return body
	}
	out, err := json.MarshalIndent(restored, "", "  ")
	if err != nil {
		return body
	}
	return append(out, '\n')
}

func adaptNetworkConfig(body, existing []byte) []byte {
	var restored, current map[string]any
	if json.Unmarshal(body, &restored) != nil || json.Unmarshal(existing, &current) != nil {
		return body
	}
	rwg, ok1 := restored["wireguard"].(map[string]any)
	cwg, ok2 := current["wireguard"].(map[string]any)
	if !ok1 || !ok2 {
		return body
	}
	changed := false
	if egress, ok := cwg["egress_interface"].(string); ok && strings.TrimSpace(egress) != "" && rwg["egress_interface"] != egress {
		rwg["egress_interface"] = egress
		changed = true
	}
	if re, ok := rwg["endpoint"].(string); ok {
		if ce, ok := cwg["endpoint"].(string); ok {
			rHost, rPort, rErr := net.SplitHostPort(strings.TrimSpace(re))
			cHost, _, cErr := net.SplitHostPort(strings.TrimSpace(ce))
			if rErr == nil && cErr == nil && net.ParseIP(rHost) != nil && net.ParseIP(cHost) != nil && rHost != cHost {
				rwg["endpoint"] = net.JoinHostPort(cHost, rPort)
				changed = true
			}
		}
	}
	if !changed {
		return body
	}
	out, err := json.MarshalIndent(restored, "", "  ")
	if err != nil {
		return body
	}
	return append(out, '\n')
}

func adaptPanelAPIConfig(body, existing []byte) []byte {
	var restored, current map[string]any
	if json.Unmarshal(body, &restored) != nil || json.Unmarshal(existing, &current) != nil {
		return body
	}
	ro, ok1 := restored["origin"].(string)
	co, ok2 := current["origin"].(string)
	if !ok1 || !ok2 {
		return body
	}
	ru, rErr := url.Parse(strings.TrimSpace(ro))
	cu, cErr := url.Parse(strings.TrimSpace(co))
	if rErr != nil || cErr != nil || ru.Scheme != "http" {
		return body
	}
	rHost := ru.Hostname()
	cHost := cu.Hostname()
	if net.ParseIP(rHost) == nil || net.ParseIP(cHost) == nil || rHost == cHost {
		return body
	}
	if port := ru.Port(); port != "" {
		ru.Host = net.JoinHostPort(cHost, port)
	} else if strings.Contains(cHost, ":") {
		ru.Host = "[" + cHost + "]"
	} else {
		ru.Host = cHost
	}
	restored["origin"] = ru.String()
	out, err := json.MarshalIndent(restored, "", "  ")
	if err != nil {
		return body
	}
	return append(out, '\n')
}

func staleOpenVPNTCPFiles(hasMain, hasTCP bool) []string {
	if !hasMain || hasTCP {
		return nil
	}
	return []string{"/var/lib/apadana/openvpn/server-tcp.conf", "/var/lib/apadana/openvpn/mgmt-tcp.sock"}
}
