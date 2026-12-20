//go:build linux

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildTarBytes(t *testing.T, fn func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeTarGzFile(t *testing.T, path string, fn func(*tar.Writer)) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestValidSSLSymlink(t *testing.T) {
	cases := []struct {
		rel    string
		target string
		want   bool
	}{
		{"var/lib/apadana/api/ssl/panel/0/main.example.com/acme/live/cert/fullchain.pem", "../../archive/cert/fullchain1.pem", true},
		{"var/lib/apadana/api/ssl/subscription/0/sub.example.com/acme/live/cert/privkey.pem", "../../archive/cert/privkey1.pem", true},
		{"var/lib/apadana/api/ssl/panel/0/main.example.com/evil.pem", "/etc/passwd", false},
		{"var/lib/apadana/api/ssl/panel/0/main.example.com/evil.pem", "../../../../../../etc/shadow", false},
		{"var/lib/apadana/api/ssl/evil.pem", "../outside.pem", false},
		{"etc/apadana/api.env", "other.env", false},
		{"var/lib/apadana/api/ssl/panel/0/main.example.com/empty.pem", "", false},
		{"var/lib/apadana/api/ssl/panel/0/main.example.com/bad.pem", "..\\archive\\a.pem", false},
		{"var/lib/apadana/api/ssl/panel/0/main.example.com/nul.pem", "a\x00b", false},
	}
	for _, tc := range cases {
		if got := validSSLSymlink(tc.rel, tc.target); got != tc.want {
			t.Fatalf("validSSLSymlink(%q, %q) = %v, want %v", tc.rel, tc.target, got, tc.want)
		}
	}
}

func TestSSLCertbotSymlinkRoundTrip(t *testing.T) {
	origRoot := sslLiveRoot
	origOwner := sslTreeOwner
	origChown := chownPath
	origLchown := lchownPath
	origPub := publishPanelFile
	t.Cleanup(func() {
		sslLiveRoot = origRoot
		sslTreeOwner = origOwner
		chownPath = origChown
		lchownPath = origLchown
		publishPanelFile = origPub
	})

	rawTar := buildTarBytes(t, func(tw *tar.Writer) {
		addDir := func(name string) {
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o700, ModTime: time.Unix(0, 0)}); err != nil {
				t.Fatal(err)
			}
		}
		addFile := func(name string, body string, mode int64) {
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: mode, ModTime: time.Unix(0, 0)}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		addLink := func(name, target string) {
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, ModTime: time.Unix(0, 0)}); err != nil {
				t.Fatal(err)
			}
		}
		addDir("./panel/0/main.example.com/acme/archive/apadana-panel-main-example-com/")
		addDir("./panel/0/main.example.com/acme/live/apadana-panel-main-example-com/")
		addDir("./panel/0/main.example.com/acme/renewal/")
		addFile("./panel/0/main.example.com/fullchain.pem", "CERTDATA", 0o644)
		addFile("./panel/0/main.example.com/privkey.pem", "KEYDATA", 0o600)
		addFile("./panel/0/main.example.com/acme/archive/apadana-panel-main-example-com/fullchain1.pem", "CERTDATA", 0o644)
		addFile("./panel/0/main.example.com/acme/archive/apadana-panel-main-example-com/privkey1.pem", "KEYDATA", 0o600)
		addFile("./panel/0/main.example.com/acme/renewal/apadana-panel-main-example-com.conf", "version = 2.0", 0o644)
		addLink("./panel/0/main.example.com/acme/live/apadana-panel-main-example-com/fullchain.pem", "../../archive/apadana-panel-main-example-com/fullchain1.pem")
		addLink("./panel/0/main.example.com/acme/live/apadana-panel-main-example-com/privkey.pem", "../../archive/apadana-panel-main-example-com/privkey1.pem")
	})

	identityPath := filepath.Join(t.TempDir(), "identity.tar.gz")
	writeTarGzFile(t, identityPath, func(tw *tar.Writer) {
		found, err := addSSLTar(tw, rawTar)
		if err != nil || !found {
			t.Fatalf("addSSLTar() = (%v, %v), want (true, nil)", found, err)
		}
	})

	sslStage := filepath.Join(t.TempDir(), "ssl")
	if err := readIdentity(identityPath, func(rel string, hdr *tar.Header, body []byte) error {
		return stageMember(sslStage, rel, hdr, body)
	}); err != nil {
		t.Fatalf("readIdentity+stageMember failed: %v", err)
	}

	lchownPath = func(string, int, int) error { return nil }
	publishPanelFile = func(src, dst string, _, _ int) error {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	}
	sslPub := filepath.Join(t.TempDir(), "ssl-pub")
	if err := publishSSL(sslStage, sslPub, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("publishSSL failed: %v", err)
	}

	liveRoot := filepath.Join(t.TempDir(), "live-ssl")
	sslLiveRoot = liveRoot
	sslTreeOwner = func() (int, int, bool) { return 0, 0, false }
	if err := ApplySSL(sslPub); err != nil {
		t.Fatalf("ApplySSL failed: %v", err)
	}

	symlinkPath := filepath.Join(liveRoot, "panel/0/main.example.com/acme/live/apadana-panel-main-example-com/fullchain.pem")
	target, err := os.Readlink(symlinkPath)
	if err != nil {
		t.Fatalf("Readlink failed: %v", err)
	}
	wantTarget := "../../archive/apadana-panel-main-example-com/fullchain1.pem"
	if target != wantTarget {
		t.Fatalf("symlink target = %q, want %q", target, wantTarget)
	}
	data, err := os.ReadFile(symlinkPath)
	if err != nil || string(data) != "CERTDATA" {
		t.Fatalf("reading through restored symlink = (%q, %v), want CERTDATA", string(data), err)
	}

	var chowned, lchowned int
	sslTreeOwner = func() (int, int, bool) { return 999, 999, true }
	chownPath = func(string, int, int) error { chowned++; return nil }
	lchownPath = func(string, int, int) error { lchowned++; return nil }
	if err := handOffSSL(liveRoot); err != nil {
		t.Fatalf("handOffSSL failed: %v", err)
	}
	if lchowned != 2 || chowned == 0 {
		t.Fatalf("ownership handoff counts: lchowned=%d chowned=%d", lchowned, chowned)
	}
}

func TestSSLSymlinkSecurityRejections(t *testing.T) {
	origRoot := sslLiveRoot
	origOwner := sslTreeOwner
	t.Cleanup(func() {
		sslLiveRoot = origRoot
		sslTreeOwner = origOwner
	})
	sslTreeOwner = func() (int, int, bool) { return 0, 0, false }

	badAddCases := []*tar.Header{
		{Name: "./panel/0/a.com/escape.pem", Typeflag: tar.TypeSymlink, Linkname: "../../../../../../etc/shadow", Mode: 0o777, ModTime: time.Unix(0, 0)},
		{Name: "./panel/0/a.com/abs.pem", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777, ModTime: time.Unix(0, 0)},
		{Name: "./panel/0/a.com/hard.pem", Typeflag: tar.TypeLink, Linkname: "./panel/0/a.com/fullchain.pem", Mode: 0o600, ModTime: time.Unix(0, 0)},
	}
	for _, hdr := range badAddCases {
		raw := buildTarBytes(t, func(tw *tar.Writer) {
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
		})
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		if _, err := addSSLTar(tw, raw); err == nil {
			t.Fatalf("addSSLTar accepted dangerous entry %+v", hdr)
		}
	}

	badIdentityCases := []*tar.Header{
		{Name: "var/lib/apadana/api/ssl/panel/0/a.com/escape.pem", Typeflag: tar.TypeSymlink, Linkname: "../../../../../../../../etc/shadow", Mode: 0o777, ModTime: time.Unix(0, 0)},
		{Name: "var/lib/apadana/api/ssl/panel/0/a.com/abs.pem", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777, ModTime: time.Unix(0, 0)},
		{Name: "etc/apadana/evil.env", Typeflag: tar.TypeSymlink, Linkname: "api.env", Mode: 0o777, ModTime: time.Unix(0, 0)},
		{Name: "var/lib/apadana/api/ssl/panel/0/a.com/hard.pem", Typeflag: tar.TypeLink, Linkname: "var/lib/apadana/api/ssl/panel/0/a.com/fullchain.pem", Mode: 0o600, ModTime: time.Unix(0, 0)},
	}
	for i, hdr := range badIdentityCases {
		p := filepath.Join(t.TempDir(), "bad.tar.gz")
		writeTarGzFile(t, p, func(tw *tar.Writer) {
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
		})
		if err := readIdentity(p, func(string, *tar.Header, []byte) error { return nil }); err != ErrArchive {
			t.Fatalf("case %d readIdentity(%s) = %v, want ErrArchive", i, hdr.Name, err)
		}
	}

	badStage := t.TempDir()
	sslLiveRoot = filepath.Join(t.TempDir(), "live")
	if err := os.MkdirAll(filepath.Join(badStage, "panel/0/a.com"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(badStage, "panel/0/a.com/evil.pem")); err != nil {
		t.Fatal(err)
	}
	if err := publishSSL(badStage, filepath.Join(t.TempDir(), "pub-bad"), os.Getuid(), os.Getgid()); err != ErrArchive {
		t.Fatalf("publishSSL accepted absolute symlink: got %v, want ErrArchive", err)
	}
	if err := ApplySSL(badStage); err != ErrArchive {
		t.Fatalf("ApplySSL accepted absolute symlink: got %v, want ErrArchive", err)
	}
}
