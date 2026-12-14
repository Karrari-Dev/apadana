//go:build linux

package ovpnservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/ovpnaccess"
	"apadana.local/apadana/internal/protocols/openvpn"
)

func TestProductServiceClosesFromThePanelLoop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn service test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	for _, name := range []string{"ovtnps0", "ovtnpc0"} {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	beforeUnit := unitFacts("openvpn.service")
	if processPresent() || unitActive("openvpn@server.service") {
		t.Fatal("a distro OpenVPN process is running")
	}
	beforeDistro := dirNames("/etc/openvpn")
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "delete", "dev", "ovtnps0").Run()
		_ = exec.Command("ip", "link", "delete", "dev", "ovtnpc0").Run()
	})

	nowTime := time.Now().UTC()
	key := testKey(t)
	am := openvpn.AuthorityMaterial{KeyID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", NodeID: "22222222-2222-4222-8222-222222222222", AuthorityID: "55555555-5555-4555-8555-555555555555", Generation: 1, Revision: 1, Version: 1, Now: nowTime}
	sm := openvpn.ServerMaterial{KeyID: am.KeyID, NodeID: am.NodeID, AuthorityID: am.AuthorityID, ServerID: "66666666-6666-4666-8666-666666666666", Generation: 1, Revision: 1, Version: 1, Now: nowTime}
	client := openvpn.Material{KeyID: am.KeyID, NodeID: am.NodeID, ResourceID: "33333333-3333-4333-8333-333333333333", Generation: 1, CredentialRevision: 2, CertificateID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", PasswordID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", CertificateVersion: 1, PasswordVersion: 4, Now: nowTime}
	authority, err := openvpn.IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	serverSeal, err := openvpn.IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := openvpn.OpenServer(key, sm, serverSeal)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := openvpn.IssueClient(key, authority, am, client, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	cert, err := openvpn.OpenCertificate(key, client, issued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := openvpn.OpenPassword(key, client, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)

	root := t.TempDir()
	if !Owned(root) {
		t.Fatal("the test directory was rejected")
	}
	serverDir := filepath.Join(root, "server")
	port := freeUDPPort(t)
	settings := openvpn.Settings{Address: "127.0.0.1", Port: port, Device: "ovtnps0", Network: "10.77.21.0", Mask: "255.255.255.0"}
	if err = openvpn.WriteService(serverDir, leaf, []openvpn.Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	service, err := Start(bin, serverDir)
	if err != nil {
		t.Fatal("product service did not start")
	}
	defer service.Stop()
	if Attached() == nil {
		t.Fatal("the running service was not attached to the loop")
	}
	liveDir := filepath.Join(root, "live")
	if err = writeClient(liveDir, port, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password); err != nil {
		t.Fatal("fixture")
	}
	live := launchClient(t, bin, liveDir)
	defer stopProcess(live)
	waitSession(t, service, client.ResourceID, true, 15*time.Second)
	note("product-open")

	one := int64(1)
	now := time.Now().Unix()
	openAccount := ovpnaccess.Account{Name: client.ResourceID, Enabled: true, Active: true, Limit: openvpn.Limit{Volume: &one, Now: now, CutoffUpload: &one}}
	if ovpnaccess.Enforce(context.Background(), Attached(), []ovpnaccess.Account{openAccount}) == nil {
		t.Fatal("a partial usage fence closed the session")
	}
	waitSession(t, service, client.ResourceID, true, 2*time.Second)
	suspended := ovpnaccess.Account{Name: "44444444-4444-4444-8444-444444444444", Enabled: true, Active: false, Limit: openvpn.Limit{Now: now, Deadline: now}}
	openAccount.Limit = openvpn.Limit{Now: now, Deadline: now}
	if ovpnaccess.Enforce(context.Background(), Attached(), []ovpnaccess.Account{suspended, openAccount}) != nil {
		t.Fatal("expiry did not close the session")
	}
	waitSession(t, service, client.ResourceID, false, 8*time.Second)
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	stored, readErr := os.ReadFile(filepath.Join(serverDir, "passwords"))
	if heldErr != nil || readErr != nil || string(held) != client.ResourceID+"\n" || bytes.Contains(held, []byte(suspended.Name)) || !bytes.Contains(stored, password) {
		t.Fatal("the product service removed the credential or closed a suspended account")
	}
	note("product-closed")
	service.Stop()
	stopProcess(live)
	if Attached() != nil {
		t.Fatal("the stopped service stayed attached")
	}
	deadline := time.Now().Add(3 * time.Second)
	for processPresent() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if processPresent() || unitActive("openvpn@server.service") || unitFacts("openvpn.service") != beforeUnit || !sameNames(beforeDistro, dirNames("/etc/openvpn")) {
		t.Fatal("the distro OpenVPN unit changed")
	}
	if !bytes.Equal(commandBytes("ip", "route", "show", "default"), beforeRoute) || !bytes.Equal(commandBytes("ip", "route", "show", "dev", "apdwg0"), beforeWG) {
		t.Fatal("host route changed")
	}
	if !deviceUp("apdwg0") || len(bytes.TrimSpace(commandBytes("ip", "route", "show", "10.77.21.0/24"))) != 0 || linkExists("ovtnps0") || linkExists("ovtnpc0") {
		t.Fatal("the test left a route or device")
	}
}

func waitSession(t *testing.T, service *Service, name string, want bool, wait time.Duration) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		open, err := service.running.SessionOpen(name)
		if err != nil {
			t.Fatal("session state unknown")
		}
		if open == want {
			return
		}
		if time.Now().After(deadline) {
			if want {
				t.Fatal("admitted client had no session")
			}
			t.Fatal("session stayed up")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func writeClient(dir string, port int, caDER, certDER []byte, key any, user, password []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil || os.Chmod(dir, 0700) != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	write := func(name string, body []byte, mode os.FileMode) error {
		path := filepath.Join(abs, name)
		if err := os.WriteFile(path, body, mode); err != nil {
			return err
		}
		return os.Chmod(path, mode)
	}
	if err = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		return err
	}
	if err = write("client.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600); err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(der)
	if err = write("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return err
	}
	auth := append(append(append([]byte{}, user...), '\n'), password...)
	auth = append(auth, '\n')
	defer clear(auth)
	if err = write("auth.txt", auth, 0600); err != nil {
		return err
	}
	config := "client\nproto udp\ndev ovtnpc0\ndev-type tun\nremote 127.0.0.1 " + itoa(port) + "\nnobind\nca " + filepath.Join(abs, "ca.crt") + "\ncert " + filepath.Join(abs, "client.crt") + "\nkey " + filepath.Join(abs, "client.key") + "\nauth-user-pass " + filepath.Join(abs, "auth.txt") + "\nremote-cert-tls server\nroute-nopull\npull-filter ignore redirect-gateway\ndata-ciphers AES-256-GCM\ntls-version-min 1.2\nhand-window 8\nconnect-retry 1\nconnect-retry-max 1\nexplicit-exit-notify 1\nremap-usr1 SIGTERM\npull-filter ignore ping\npull-filter ignore ping-restart\nping 1\nping-exit 4\nverb 3\n"
	if strings.Contains(config, string(password)) || strings.Contains(config, "redirect-gateway def1") {
		return os.ErrInvalid
	}
	return write("client.conf", []byte(config), 0600)
}

func launchClient(t *testing.T, bin, dir string) *exec.Cmd {
	t.Helper()
	logFile, err := os.OpenFile(filepath.Join(dir, "service.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command(bin, "--cd", dir, "--config", filepath.Join(dir, "client.conf"))
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatal("client did not launch")
	}
	go func() {
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
	}()
	return cmd
}

func stopProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	time.Sleep(300 * time.Millisecond)
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = exec.Command("ip", "link", "delete", "dev", "ovtnpc0").Run()
}

func testKey(t *testing.T) [32]byte {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil || bytes.Equal(key[:], make([]byte, 32)) {
		t.Fatal("fixture")
	}
	return key
}

func clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("fixture")
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.Port == 0 {
		t.Fatal("fixture")
	}
	return addr.Port
}

func unitActive(name string) bool {
	out, err := exec.Command("systemctl", "is-active", name).Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

func unitFacts(name string) string {
	out, _ := exec.Command("systemctl", "show", name, "-p", "ActiveState", "-p", "SubState", "-p", "Type", "--no-pager").Output()
	return string(out)
}

func processPresent() bool {
	out, err := exec.Command("pgrep", "-x", "openvpn").Output()
	if err != nil {
		return false
	}
	for _, pid := range strings.Fields(string(out)) {
		raw, readErr := os.ReadFile("/proc/" + pid + "/cmdline")
		if readErr != nil || !bytes.Contains(raw, []byte("/var/lib/apadana/openvpn/")) {
			return true
		}
	}
	return false
}

func dirNames(path string) []string {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func linkExists(name string) bool {
	return exec.Command("ip", "link", "show", "dev", name).Run() == nil
}

func deviceUp(name string) bool {
	out, err := exec.Command("ip", "-o", "link", "show", "dev", name).Output()
	return err == nil && (bytes.Contains(out, []byte(",UP")) || bytes.Contains(out, []byte("<UP")))
}

func commandBytes(name string, args ...string) []byte {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return nil
	}
	return out
}

func note(msg string) {
	path := os.Getenv("APADANA_OVPN_STATUS")
	if path == "" || strings.ContainsAny(msg, "\r\n") || len(msg) > 80 {
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = file.WriteString(msg + "\n")
	_ = file.Close()
}
