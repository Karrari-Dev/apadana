package openvpn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialFileReadUsesPerFileBound(t *testing.T) {
	body := make([]byte, 65537)
	path := filepath.Join(t.TempDir(), "passwords")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := readTrustFile(path, trustSizeLimit("passwords"))
	if err != nil || len(raw) != len(body) {
		t.Fatal("valid-size credential store rejected")
	}
	if raw, err = readTrustFile(path, trustSizeLimit("server.crt")); err == nil || raw != nil {
		t.Fatal("over-limit trust data accepted")
	}
}
