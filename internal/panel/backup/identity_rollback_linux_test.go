package backup

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func writeIdentityArchive(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if tw.Close() != nil || gz.Close() != nil || f.Close() != nil {
		t.Fatal("archive")
	}
}

func TestFailedRestorePutsThePanelIdentityFilesBack(t *testing.T) {
	work := t.TempDir()
	root := t.TempDir()
	keyring := filepath.Join(root, "etc/apadana/protocol-keyring.json")
	if err := os.MkdirAll(filepath.Dir(keyring), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyring, []byte("fresh panel key"), 0o640); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(work, "vpn-identity.tar.gz")
	writeIdentityArchive(t, archive, map[string]string{
		"etc/apadana/protocol-keyring.json":             "backup key",
		"var/lib/apadana/openvpn/pki/ca.crt":            "backup ca",
		"var/lib/apadana/api/ssl/panel/0/h/privkey.pem": "ssl",
	})
	snapshot := filepath.Join(work, "job.identity.tar")
	if err := captureIdentity(archive, root, snapshot); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "var/lib/apadana/openvpn/pki/ca.crt")
	if err := os.MkdirAll(filepath.Dir(ca), 0o700); err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(keyring, []byte("backup key"), 0o600) != nil || os.WriteFile(ca, []byte("backup ca"), 0o600) != nil {
		t.Fatal("simulated install")
	}
	if err := revertIdentity(snapshot, root); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(keyring)
	if err != nil || string(body) != "fresh panel key" {
		t.Fatalf("keyring after rollback: %q %v", body, err)
	}
	if info, _ := os.Stat(keyring); info.Mode().Perm() != 0o640 {
		t.Fatalf("keyring mode after rollback: %v", info.Mode())
	}
	if _, err := os.Stat(ca); !os.IsNotExist(err) {
		t.Fatal("a file the failed restore created was left behind")
	}
	if err := revertIdentity(filepath.Join(work, "missing.tar"), root); err != nil {
		t.Fatal("a missing snapshot must be a no-op", err)
	}
}
