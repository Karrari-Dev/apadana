//go:build linux

package openvpn

import (
	"bytes"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestClientFileAdmitsOnATemporaryDaemon(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn profile test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = exec.LookPath("ip"); err != nil {
		t.Fatal("tunnel tools are missing")
	}
	if _, err = os.Stat("/dev/net/tun"); err != nil {
		t.Fatal("tun device is missing")
	}
	const pool = "10.77.32.0/24"
	_, network, err := net.ParseCIDR(pool)
	if err != nil || network.Contains(net.ParseIP("10.66.10.1")) || network.Contains(net.ParseIP("10.77.30.1")) {
		t.Fatal("test pool overlaps a product pool")
	}
	serverDev, clientDev := "ovtncf0", "ovtncf1"
	t.Cleanup(func() {
		deleteTestDevice(serverDev)
		deleteTestDevice(clientDev)
	})
	beforeLinks := linkSet()
	t.Cleanup(func() {
		for name := range linkSet() {
			if _, ok := beforeLinks[name]; ok {
				continue
			}
			if strings.HasPrefix(name, "ovtn") || strings.HasPrefix(name, "tun") {
				_ = exec.Command("ip", "link", "delete", "dev", name).Run()
			}
		}
	})
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	beforePanel := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	beforeDistro := commandBytes("systemctl", "show", "openvpn.service", "-p", "ActiveState", "-p", "SubState", "-p", "Type", "--value")
	product := "/var/lib/apadana/openvpn"
	beforePasswords := quietFile(filepath.Join(product, "passwords"))
	beforeHeld := quietFile(filepath.Join(product, "held"))
	productSocket := isSocket(filepath.Join(product, "mgmt.sock"))
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("test pool is already routed")
	}

	now := time.Now().UTC()
	key := testKey(t)
	am, sm, client := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	serverSeal, err := IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := OpenServer(key, sm, serverSeal)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClient(key, authority, am, client, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, client, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)
	port := freeUDPPort(t)
	if port == 41194 {
		port = freeUDPPort(t)
	}
	profile, err := ClientFile(key, client, issued.Certificate, issued.Password, "127.0.0.1", port)
	if err != nil {
		t.Fatal("profile was not rendered")
	}
	config, secret := profile.Config(), profile.Password()
	defer clear(config)
	defer clear(secret)

	root := t.TempDir()
	if strings.Contains(root, product) {
		t.Fatal("test used the installed directory")
	}
	serverDir := filepath.Join(root, "server")
	settings := Settings{Address: "127.0.0.1", Port: port, Device: serverDev, Network: "10.77.32.0", Mask: "255.255.255.0"}
	if err = WriteService(serverDir, leaf, []Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("temporary service was not written")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		t.Fatal("temporary daemon did not start")
	}
	defer server.Stop()

	clientDir := filepath.Join(root, "client")
	if err = os.MkdirAll(clientDir, 0700); err != nil {
		t.Fatal("fixture")
	}
	if err = writePrivate(filepath.Join(clientDir, "profile.ovpn"), config, 0600); err != nil || writePrivate(filepath.Join(clientDir, "auth.txt"), secret, 0600) != nil {
		t.Fatal("profile was not saved")
	}
	live := launchProfile(t, bin, clientDir, clientDev)
	defer live.Stop()
	if live.WaitReady(15*time.Second) != nil {
		note("client-" + classifyOpenVPNLog(live.log))
		note("server-" + classifyOpenVPNLog(filepath.Join(serverDir, "service.log")))
		live.Stop()
		t.Fatal("saved profile did not start")
	}
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "ok")
	note("profile-admitted")
	if !deviceUp(clientDev) {
		t.Fatal("saved profile used another device")
	}
	live.Stop()
	select {
	case <-live.exited:
		note("client-exited")
	default:
		note("client-alive")
	}
	waitSession(t, server, client.ResourceID, false, 45*time.Second)

	wrong := wrongPassword(password)
	defer clear(wrong)
	badDir := filepath.Join(root, "bad")
	if err = os.MkdirAll(badDir, 0700); err != nil || writePrivate(filepath.Join(badDir, "profile.ovpn"), config, 0600) != nil || writePrivate(filepath.Join(badDir, "auth.txt"), []byte(client.ResourceID+"\n"+string(wrong)+"\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	rejected := launchProfile(t, bin, badDir, clientDev)
	defer rejected.Stop()
	if rejected.WaitReady(8*time.Second) == nil {
		t.Fatal("wrong password started")
	}
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "reject")
	note("profile-rejected")
	rejected.Stop()
	server.Stop()

	if !bytes.Equal(quietFile(filepath.Join(product, "passwords")), beforePasswords) || !bytes.Equal(quietFile(filepath.Join(product, "held")), beforeHeld) {
		t.Fatal("installed directory changed")
	}
	if productSocket && !isSocket(filepath.Join(product, "mgmt.sock")) {
		t.Fatal("product socket changed")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service"), beforePanel) {
		t.Fatal("panel restarted")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service"), beforeNode) {
		t.Fatal("local node restarted")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "openvpn.service", "-p", "ActiveState", "-p", "SubState", "-p", "Type", "--value"), beforeDistro) {
		t.Fatal("distro openvpn unit changed")
	}
	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") || len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("host network changed")
	}
	after := linkSet()
	for name := range after {
		if _, ok := beforeLinks[name]; ok {
			continue
		}
		if strings.HasPrefix(name, "ovtn") || strings.HasPrefix(name, "tun") {
			_ = exec.Command("ip", "link", "delete", "dev", name).Run()
		}
	}
	for name := range linkSet() {
		if _, ok := beforeLinks[name]; !ok {
			t.Fatal("a test device remained")
		}
	}
}

func launchProfile(t *testing.T, bin, dir, device string) *Running {
	t.Helper()
	logPath := filepath.Join(dir, "service.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command(bin, "--route-nopull", "--pull-filter", "ignore", "redirect-gateway", "--remap-usr1", "SIGTERM", "--pull-filter", "ignore", "ping", "--pull-filter", "ignore", "ping-restart", "--ping", "1", "--ping-exit", "8", "--connect-retry", "1", "--connect-retry-max", "1", "--cd", dir, "--config", filepath.Join(dir, "profile.ovpn"), "--auth-user-pass", filepath.Join(dir, "auth.txt"), "--dev", device, "--dev-type", "tun", "--explicit-exit-notify", "1", "--writepid", filepath.Join(dir, "service.pid"))
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatal("client did not launch")
	}
	running := &Running{cmd: cmd, device: device, log: logPath, exited: make(chan struct{})}
	go func() {
		running.waitErr = cmd.Wait()
		_ = logFile.Close()
		close(running.exited)
	}()
	return running
}

func wrongPassword(password []byte) []byte {
	out := bytes.Repeat([]byte("A"), len(password))
	if bytes.Equal(out, password) {
		out = bytes.Repeat([]byte("B"), len(password))
	}
	return out
}

func quietFile(path string) []byte {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return body
}

func classifyOpenVPNLog(path string) string {
	body := quietFile(path)
	for _, item := range []struct{ needle, token string }{
		{"Options error", "options"},
		{"Unrecognized option", "unrecognized"},
		{"AUTH_FAILED", "auth"},
		{"TLS Error", "tls"},
		{"Cannot ioctl", "ioctl"},
		{"Cannot allocate TUN", "tun"},
		{"Address already in use", "bind"},
		{"Inactivity timeout", "timeout"},
		{"auth-user-pass", "auth-user-pass"},
		{"Initialization Sequence Completed", "ready"},
	} {
		if bytes.Contains(body, []byte(item.needle)) {
			return item.token
		}
	}
	if len(body) == 0 {
		return "empty"
	}
	return "unclassified"
}

func isSocket(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}
