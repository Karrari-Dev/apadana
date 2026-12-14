package sslhost

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func issuedPair(t *testing.T, hostname string, start, end time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{hostname}, NotBefore: start, NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestFinishValidatesIssuedPairBeforeActivation(t *testing.T) {
	now := time.Now()
	cert, key := issuedPair(t, "panel.example.com", now.Add(-time.Hour), now.Add(time.Hour))
	otherCert, otherKey := issuedPair(t, "other.example.com", now.Add(-time.Hour), now.Add(time.Hour))
	expired, expiredKey := issuedPair(t, "panel.example.com", now.Add(-2*time.Hour), now.Add(-time.Hour))
	future, futureKey := issuedPair(t, "panel.example.com", now.Add(time.Hour), now.Add(2*time.Hour))
	for _, tc := range []struct {
		name      string
		cert, key []byte
	}{
		{"valid", cert, key}, {"mismatch", cert, otherKey}, {"other host", otherCert, otherKey}, {"expired", expired, expiredKey}, {"future", future, futureKey}, {"bad pem", []byte("private sample"), key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live, published := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(live, "fullchain.pem"), tc.cert, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(live, "privkey.pem"), tc.key, 0600); err != nil {
				t.Fatal(err)
			}
			err := finish(published, live, "panel.example.com", nil)
			if tc.name == "valid" {
				if err != nil || !Present(published) {
					t.Fatalf("valid cert not published: %v", err)
				}
				if status, _, _ := ReadStatus(published); status != "active" {
					t.Fatal("valid cert not active")
				}
			} else if err == nil || Present(published) || strings.Contains(err.Error(), "private sample") {
				t.Fatalf("invalid material accepted or leaked: %v", err)
			}
		})
	}
}

func TestCertbotSetupUsesBoundedUpdateThenInstall(t *testing.T) {
	var calls [][]string
	p := filepath.Join(t.TempDir(), "certbot")
	missing := func() (string, error) {
		if len(calls) == 2 {
			return p, nil
		}
		return "", os.ErrNotExist
	}
	run := func(limit time.Duration, name string, args ...string) error {
		if limit <= 0 || limit > 3*time.Minute {
			t.Fatalf("unbounded apt command: %v", limit)
		}
		calls = append(calls, append([]string{name}, args...))
		return nil
	}
	bin, err := ensureCertbot(missing, run)
	if err != nil || bin != p || len(calls) != 2 || !reflect.DeepEqual(calls[0][:2], []string{"apt-get", "update"}) || !reflect.DeepEqual(calls[1][:2], []string{"apt-get", "install"}) {
		t.Fatalf("wrong package preparation: %v %v %v", bin, err, calls)
	}
	calls = nil
	_, err = ensureCertbot(missing, func(limit time.Duration, name string, args ...string) error {
		calls = append(calls, args)
		return os.ErrPermission
	})
	if err == nil || len(calls) != 1 || !strings.Contains(err.Error(), "package index") || strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("package update error was not correctly surfaced: %v %v", err, calls)
	}
}

func TestCertbotFailuresNeverEchoCommandOutput(t *testing.T) {
	bin, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ output, want string }{
		{"DNS problem: NXDOMAIN enrollment-token", "DNS"},
		{"unauthorized Invalid response; enrollment-token", "validation"},
		{"Timeout during connect (likely firewall problem); enrollment-token", "TCP port 80"},
		{"unknown enrollment-token", "Let's Encrypt"},
	} {
		err := runCertbot(bin, []string{"-c", "printf '%s' \"$1\"; exit 1", "sh", tc.output})
		if err == nil || strings.Contains(err.Error(), "enrollment-token") || !strings.Contains(err.Error(), tc.want) || PublicError(err.Error()) != err.Error() {
			t.Fatalf("unsafe, unspecific, or unstable error: %v", err)
		}
	}
}

func TestCertificateProgressReportsOnlyOperationsActuallyRun(t *testing.T) {
	var stages []Stage
	post := func(stage Stage) { stages = append(stages, stage) }
	installed := func() (string, error) { return "certbot", nil }
	never := func(time.Duration, string, ...string) error {
		t.Fatal("package operations ran for installed Certbot")
		return nil
	}
	if _, err := prepareCertbot(installed, never, post); err != nil || !reflect.DeepEqual(stages, []Stage{StageCertbot}) {
		t.Fatal("installed Certbot should skip package progress")
	}
	stages = nil
	missing := func() (string, error) { return "", os.ErrNotExist }
	failInstall := func(_ time.Duration, _ string, args ...string) error {
		if args[0] == "install" {
			return os.ErrPermission
		}
		return nil
	}
	if _, err := prepareCertbot(missing, failInstall, post); err == nil || ErrorCode(err.Error()) != "apt_install" || !reflect.DeepEqual(stages, []Stage{StageCertbot, StagePackageIndex, StagePackageInstall}) {
		t.Fatal("package stages did not reflect the failing install")
	}
	stages = nil
	if err := finishProgress(t.TempDir(), t.TempDir(), "panel.example.test", nil, post); err == nil || ErrorCode(err.Error()) != "certificate_files" || !reflect.DeepEqual(stages, []Stage{StageValidate}) {
		t.Fatal("an incomplete certificate advanced past validation")
	}
}
