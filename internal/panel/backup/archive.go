package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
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
	if len(parts) == 2 && (parts[0] == "commit" || parts[0] == "rollback") && ValidID(parts[1]) {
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
