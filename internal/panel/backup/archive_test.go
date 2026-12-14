package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSafeExtractRejectsEscape(t *testing.T) {
	for _, name := range []string{"../outside", "/tmp/outside", "link"} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: 1, Format: tar.FormatPAX}
		if name == "link" {
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = "elsewhere"
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil || gz.Close() != nil {
			t.Fatal("close")
		}
		dest := t.TempDir()
		if err := SafeExtract(bytes.NewReader(buf.Bytes()), dest, MaxExtractBytes); err != ErrArchive {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestVerifyAndModes(t *testing.T) {
	dir := t.TempDir()
	dump := gzipBytes(t, []byte("COPY users\n"))
	if err := os.WriteFile(filepath.Join(dir, "database.sql.gz"), dump, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "apadana.env"), []byte("APADANA_DATABASE_NAME=apadana\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "var/lib/apadana/wireguard")
	if err := os.MkdirAll(key, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(key, "server.key"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "var/lib/apadana/l2tp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteSums(dir); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDir(dir); err != nil {
		t.Fatal(err)
	}
	if ModeFor("var/lib/apadana/wireguard/server.key", false) != 0o600 || ModeFor("var/lib/apadana/l2tp", true) != 0o2750 || ModeFor("var/lib/apadana/l2tp/session-up", false) != 0o700 {
		t.Fatal("mode table")
	}
	if runtime.GOOS == "linux" {
		if err := ApplyModes(dir); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(filepath.Join(key, "server.key"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("key mode %v", info)
		}
	}
	archive := filepath.Join(t.TempDir(), "out.tar.gz")
	if err := PackDir(dir, archive); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	err = SafeExtract(f, out, MaxExtractBytes)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDir(out); err != nil {
		t.Fatal(err)
	}
}

func TestParseCommand(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	other := "22222222-2222-4222-8222-222222222222"
	op, job, source, archive, ok := ParseCommand("create:" + id)
	if !ok || op != "create" || job != id || archive != id || source != "" {
		t.Fatalf("create %s %s %s %v", op, job, archive, ok)
	}
	op, job, source, archive, ok = ParseCommand("restore:upload:" + id + ":" + other)
	if !ok || op != "restore" || job != id || source != "upload" || archive != other {
		t.Fatal("restore")
	}
	op, job, _, _, ok = ParseCommand("commit:" + id)
	if !ok || op != "commit" || job != id {
		t.Fatal("commit")
	}
	op, _, _, _, ok = ParseCommand("rollback:" + id)
	if !ok || op != "rollback" {
		t.Fatal("rollback")
	}
	if _, _, _, _, ok = ParseCommand("create:nope"); ok {
		t.Fatal("bad create")
	}
	if !outputTree("var/lib/apadana/l2tp/backup-out") || !outputTree("var/lib/apadana/l2tp/backup-out/a.status") || outputTree("var/lib/apadana/l2tp") || outputTree("var/lib/apadana/l2tp/backup-out-extra") {
		t.Fatal("output tree")
	}
	if restoreMode("var/lib/apadana/openvpn/server.key", 0o644, false) != 0o600 || restoreMode("etc/ipsec.conf", 0o644, false) != 0o644 || restoreMode("var/lib/apadana/l2tp", 0o751, true) != 0o751 {
		t.Fatal("restore mode")
	}
}

func TestBackupIncludesPanelConfig(t *testing.T) {
	for _, rel := range []string{
		"etc/apadana",
		"etc/apadana/panel-api.json",
		"etc/apadana/protocol-keyring.json",
		"etc/apadana/tls-certificate.pem",
		"etc/apadana/tls-private.key",
		"etc/apadana/wireguard-server.key",
		"etc/apadana/local-node.json",
		"var/lib/apadana/install",
		"var/lib/apadana/install/material.json",
		"var/lib/apadana/install/ownership.json",
		"var/lib/apadana/install/admin-bootstrap.json",
	} {
		if !AllowedIdentity(rel) {
			t.Fatal(rel)
		}
	}
	if ModeFor("etc/apadana", true) != 0o755 || ModeFor("etc/apadana/panel-api.json", false) != 0o600 || ModeFor("etc/apadana/protocol-keyring.json", false) != 0o600 || ModeFor("etc/apadana/tls-private.key", false) != 0o600 || ModeFor("etc/apadana/postgresql.conf", false) != 0o644 {
		t.Fatal("config modes")
	}
	if ModeFor("var/lib/apadana/install", true) != 0o700 || ModeFor("var/lib/apadana/install/material.json", false) != 0o600 {
		t.Fatal("install modes")
	}
	if restoreMode("etc/apadana/protocol-keyring.json", 0o644, false) != 0o600 || restoreMode("etc/apadana/tls-private.key", 0o600, false) != 0o600 || restoreMode("etc/apadana/postgresql.conf", 0o644, false) != 0o644 || restoreMode("var/lib/apadana/install/ownership.json", 0o640, false) != 0o600 {
		t.Fatal("restore keeps secrets private")
	}
}

func TestBadChecksumAndRetention(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "database.sql.gz"), gzipBytes(t, []byte("ok")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "apadana.env"), []byte("APADANA_DATABASE_NAME=apadana\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  database.sql.gz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDir(dir); err != ErrArchive {
		t.Fatalf("checksum %v", err)
	}
	old := filepath.Join(dir, "old.tar.gz")
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-15 * 24 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := Retain(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old archive stayed")
	}
}

func gzipBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(body); err != nil || gz.Close() != nil {
		t.Fatal("gzip")
	}
	return buf.Bytes()
}
