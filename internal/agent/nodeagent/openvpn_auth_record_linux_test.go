//go:build linux

package nodeagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeOpenVPNAuthReadsPrivateCredentialFile(t *testing.T) {
	dir := t.TempDir()
	vpn := filepath.Join(dir, "openvpn")
	if err := os.Mkdir(vpn, 0700); err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(nodeOpenVPNAuth, "/var/lib/apadana/node", dir)
	if strings.Contains(script, "-v p=") {
		t.Fatal("credential was passed to an external process as an argument")
	}
	auth := filepath.Join(vpn, "auth.sh")
	if err := os.WriteFile(auth, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, input, record string
		allowed             bool
	}{
		{"versioned", "alpha%\tbeta9", "alpha%25%09beta9\t0\t0\tapv2", true},
		{"legacy", "ordinaryPass9", "ordinaryPass9\t0\t0", true},
		{"wrong", "otherPass7", "ordinaryPass9\t0\t0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(vpn, "users"), []byte("SampleUser\t"+tc.record+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(dir, "input")
			if err := os.WriteFile(input, []byte("SampleUser\n"+tc.input+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ok := exec.Command("sh", auth, input).Run() == nil
			if ok != tc.allowed {
				t.Fatal("unexpected auth result")
			}
		})
	}
}
