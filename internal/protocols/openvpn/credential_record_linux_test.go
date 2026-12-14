//go:build linux

package openvpn

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCredentialRecordPreservesSeparatorsAndKeepsSerial(t *testing.T) {
	dir := t.TempDir()
	const resource = "44444444-4444-4444-8444-444444444444"
	pass := []byte("example%\tpassword9")
	status := filepath.Join(dir, "auth-result")
	db := filepath.Join(dir, "passwords")
	script, err := authScript(db, status)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"auth.sh": script, "passwords": encodeLogins([]Login{{Name: resource, Username: "SampleVPN", Password: pass, Serial: "41"}}), "input": append(append([]byte("SampleVPN\n"), pass...), '\n'), "serials": []byte(resource + " 92\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		serial, stage, result string
		allowed               bool
	}{
		{"41", "accepted", "ok", true}, {"92", "certificate-serial-mismatch", "reject", false},
	} {
		cmd := exec.Command("sh", filepath.Join(dir, "auth.sh"), filepath.Join(dir, "input"))
		cmd.Env = append(os.Environ(), "common_name="+resource, "tls_serial_0="+tc.serial, "APADANA_OPENVPN_AUTH_TRACE=1")
		out, err := cmd.CombinedOutput()
		got, readErr := os.ReadFile(status)
		if (err == nil) != tc.allowed || readErr != nil || string(bytes.TrimSpace(got)) != tc.result || !bytes.Contains(out, []byte("auth-stage="+tc.stage)) || bytes.Contains(out, pass) {
			t.Fatalf("unexpected authentication result for stage %s", tc.stage)
		}
	}
}
