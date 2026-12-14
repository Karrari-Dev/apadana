//go:build linux

package openvpn

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
)

func TestPreparedAccountAdmitsOneClient(t *testing.T) {
	dir := os.Getenv("APADANA_OPENVPN_ADMIT_DIR")
	if dir == "" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("openvpn admit test needs root")
	}
	abs, err := filepath.Abs(dir)
	product := "/var/lib/apadana/openvpn"
	if err != nil || filepath.Base(abs) != "apadana-ovpn-admit" || abs == product || strings.HasPrefix(abs, product+"/") {
		t.Fatal("admit directory was not private")
	}
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	name, serverDev, clientDev, pool := readAdmitMeta(t, abs)
	if _, exists := linkSet()[serverDev]; exists {
		t.Fatal("test device was already present")
	}
	if _, exists := linkSet()[clientDev]; exists {
		t.Fatal("test device was already present")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = exec.LookPath("ip"); err != nil || os.Getenv("APADANA_OVPN_STATUS") == "" {
		t.Fatal("admit proof is missing its status file")
	}
	_, network, err := net.ParseCIDR(pool)
	if err != nil || network.Contains(net.ParseIP("10.66.10.1")) || network.Contains(net.ParseIP("10.77.30.1")) {
		t.Fatal("test pool overlaps a product pool")
	}
	conf, err := os.ReadFile(filepath.Join(abs, "server", "server.conf"))
	if err != nil || !bytes.Contains(conf, []byte("dev "+serverDev+"\n")) || !bytes.Contains(conf, []byte("server 10.77.33.0 255.255.255.0\n")) || !bytes.Contains(conf, []byte("local 127.0.0.1\n")) || bytes.Contains(conf, []byte("0.0.0.0")) || bytes.Contains(conf, []byte("41194")) || bytes.Contains(conf, []byte("apovpn0")) || bytes.Contains(conf, []byte("10.77.30")) || bytes.Contains(conf, []byte("10.66.10")) {
		t.Fatal("prepared service was not private")
	}
	t.Cleanup(func() {
		deleteTestDevice(serverDev)
		deleteTestDevice(clientDev)
	})
	beforeLinks := linkSet()
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	beforePanel := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	beforePasswords := quietFile(filepath.Join(product, "passwords"))
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("test pool is already routed")
	}

	server, err := Start(bin, filepath.Join(abs, "server"))
	if err != nil {
		note("server-" + classifyOpenVPNLog(filepath.Join(abs, "server", "service.log")))
		t.Fatal("temporary daemon did not start")
	}
	defer server.Stop()
	live := launchProfile(t, bin, filepath.Join(abs, "client"), clientDev)
	defer live.Stop()
	if live.WaitReady(15*time.Second) != nil {
		note("client-" + classifyOpenVPNLog(live.log))
		note("server-" + classifyOpenVPNLog(filepath.Join(abs, "server", "service.log")))
		t.Fatal("saved profile did not start")
	}
	waitSession(t, server, name, true, 8*time.Second)
	expectAuth(t, filepath.Join(abs, "server", "auth-result"), "ok")
	note("account-admitted")
	live.Stop()
	waitSession(t, server, name, false, 45*time.Second)

	bad := filepath.Join(abs, "bad")
	if os.MkdirAll(bad, 0700) != nil {
		t.Fatal("fixture")
	}
	profile, err := os.ReadFile(filepath.Join(abs, "client", "profile.ovpn"))
	wrong, wrongErr := os.ReadFile(filepath.Join(abs, "client", "auth-wrong.txt"))
	if err != nil || wrongErr != nil || writePrivate(filepath.Join(bad, "profile.ovpn"), profile, 0600) != nil || writePrivate(filepath.Join(bad, "auth.txt"), wrong, 0600) != nil {
		t.Fatal("fixture")
	}
	_ = os.Remove(filepath.Join(abs, "server", "auth-result"))
	rejected := launchProfile(t, bin, bad, clientDev)
	defer rejected.Stop()
	if rejected.WaitReady(8*time.Second) == nil {
		t.Fatal("wrong secret started")
	}
	expectAuth(t, filepath.Join(abs, "server", "auth-result"), "reject")
	note("account-rejected")
	rejected.Stop()
	server.Stop()

	if !bytes.Equal(quietFile(filepath.Join(product, "passwords")), beforePasswords) {
		t.Fatal("installed directory changed")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service"), beforePanel) {
		t.Fatal("panel restarted")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service"), beforeNode) {
		t.Fatal("local node restarted")
	}
	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") || len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("host network changed")
	}
	for linkName := range linkSet() {
		if _, ok := beforeLinks[linkName]; ok {
			continue
		}
		if strings.HasPrefix(linkName, "ovtn") || strings.HasPrefix(linkName, "tun") {
			_ = exec.Command("ip", "link", "delete", "dev", linkName).Run()
		}
	}
	for linkName := range linkSet() {
		if _, ok := beforeLinks[linkName]; !ok {
			t.Fatal("a test device remained")
		}
	}
}

func readAdmitMeta(t *testing.T, dir string) (string, string, string, string) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "meta"))
	if err != nil {
		t.Fatal("prepared account was missing")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.Contains(value, " ") {
			t.Fatal("prepared account was not private")
		}
		fields[key] = value
	}
	name, serverDev, clientDev, pool := fields["name"], fields["serverDev"], fields["clientDev"], fields["pool"]
	if !command.ValidID(name) || serverDev != "ovtnad0" || clientDev != "ovtnad1" || pool != "10.77.33.0/24" {
		t.Fatal("prepared account was not private")
	}
	return name, serverDev, clientDev, pool
}

func TestPreparedAccountClosesOnVolumeAndExpiry(t *testing.T) {
	dir := os.Getenv("APADANA_OPENVPN_ADMIT_DIR")
	if dir == "" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("openvpn admit test needs root")
	}
	abs, err := filepath.Abs(dir)
	product := "/var/lib/apadana/openvpn"
	if err != nil || filepath.Base(abs) != "apadana-ovpn-admit" || abs == product || strings.HasPrefix(abs, product+"/") {
		t.Fatal("admit directory was not private")
	}
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	name, serverDev, clientDev, pool := readAdmitMeta(t, abs)
	for _, dev := range []string{serverDev, clientDev, "ovtnad2"} {
		if _, exists := linkSet()[dev]; exists {
			t.Fatal("test device was already present")
		}
	}
	if bytes.Contains(commandBytes("ip", "netns", "list"), []byte("ovpnns1")) {
		t.Fatal("test namespace was already present")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = exec.LookPath("ip"); err != nil || os.Getenv("APADANA_OVPN_STATUS") == "" {
		t.Fatal("admit proof is missing its status file")
	}
	_, network, err := net.ParseCIDR(pool)
	if err != nil || network.Contains(net.ParseIP("10.66.10.1")) || network.Contains(net.ParseIP("10.77.30.1")) {
		t.Fatal("test pool overlaps a product pool")
	}
	conf, err := os.ReadFile(filepath.Join(abs, "server", "server.conf"))
	if err != nil || !bytes.Contains(conf, []byte("dev "+serverDev+"\n")) || !bytes.Contains(conf, []byte("server 10.77.33.0 255.255.255.0\n")) || !bytes.Contains(conf, []byte("local 127.0.0.1\n")) || bytes.Contains(conf, []byte("0.0.0.0")) || bytes.Contains(conf, []byte("41194")) || bytes.Contains(conf, []byte("apovpn0")) || bytes.Contains(conf, []byte("10.77.30")) || bytes.Contains(conf, []byte("10.66.10")) {
		t.Fatal("prepared service was not private")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "delete", "ovpnns1").Run()
		deleteTestDevice(serverDev)
		deleteTestDevice(clientDev)
		deleteTestDevice("ovtnad2")
	})
	beforeLinks := linkSet()
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	beforePanel := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	beforePasswords := quietFile(filepath.Join(product, "passwords"))
	accountFile := quietFile(filepath.Join(abs, "server", "passwords"))
	if len(accountFile) == 0 || len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("test pool is already routed")
	}

	server, err := Start(bin, filepath.Join(abs, "server"))
	if err != nil {
		note("server-" + classifyOpenVPNLog(filepath.Join(abs, "server", "service.log")))
		t.Fatal("temporary daemon did not start")
	}
	defer server.Stop()
	live := launchProfile(t, bin, filepath.Join(abs, "client"), clientDev)
	defer live.Stop()
	if live.WaitReady(15*time.Second) != nil {
		note("client-" + classifyOpenVPNLog(live.log))
		t.Fatal("saved profile did not start")
	}
	waitSession(t, server, name, true, 8*time.Second)
	one := int64(1)
	if _, closed, err := server.EnforceLimit(name, Limit{Volume: &one, Now: time.Now().Unix(), CutoffUpload: &one}); err == nil || closed {
		t.Fatal("a partial usage fence closed the session")
	}
	if _, closed, err := server.EnforceLimit(name, Limit{Now: time.Now().Unix()}); err != nil || closed {
		t.Fatal("an open account was closed")
	}
	if !waitTunnelAddress(clientDev, "10.77.33.2/") {
		t.Fatal("client tunnel had no address")
	}
	isolateAdmitServer(t)
	stopSink := startAdmitSink(t)
	defer stopSink()
	sendAdmitUpload(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		usage, usageErr := server.SessionUsage(name)
		if usageErr != nil {
			t.Fatal("live usage was not read")
		}
		if usage.UploadBytes >= 1000 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("usage did not reach the volume")
		}
		time.Sleep(200 * time.Millisecond)
	}
	volume := int64(1000)
	final, closed, err := server.EnforceLimit(name, Limit{Volume: &volume, Now: time.Now().Unix()})
	if err != nil || !closed || final.Terminal || final.Sequence < 1 || final.UploadBytes < 1000 || final.DownloadBytes < 0 {
		t.Fatal("volume did not record and close the session")
	}
	waitSession(t, server, name, false, 8*time.Second)
	kept, err := server.RecordedUsage(name)
	if err != nil || kept != final {
		t.Fatal("the final sample was not stored")
	}
	if _, stillClosed, err := server.EnforceLimit(name, Limit{Volume: &volume, Now: time.Now().Unix()}); err != nil || !stillClosed {
		t.Fatal("a closed account was released")
	}
	note("limit-volume")
	live.Stop()
	deleteTestDevice(clientDev)

	heldDir := filepath.Join(abs, "held")
	copyAdmitClient(t, filepath.Join(abs, "client"), heldDir)
	_ = os.Remove(filepath.Join(abs, "server", "auth-result"))
	rejected := launchProfile(t, bin, heldDir, "ovtnad2")
	defer rejected.Stop()
	if rejected.WaitReady(8*time.Second) == nil {
		t.Fatal("closed client connected again")
	}
	expectAuth(t, filepath.Join(abs, "server", "auth-result"), "held")
	note("limit-held")
	rejected.Stop()
	deleteTestDevice("ovtnad2")

	if _, closed, err = server.EnforceLimit(name, Limit{Now: time.Now().Unix()}); err != nil || closed {
		t.Fatal("renewal did not release the client")
	}
	againDir := filepath.Join(abs, "again")
	copyAdmitClient(t, filepath.Join(abs, "client"), againDir)
	_ = os.Remove(filepath.Join(abs, "server", "auth-result"))
	again := launchProfile(t, bin, againDir, clientDev)
	defer again.Stop()
	if again.WaitReady(15*time.Second) != nil {
		note("renew-" + classifyOpenVPNLog(again.log))
		t.Fatal("renewed client did not start")
	}
	waitSession(t, server, name, true, 8*time.Second)
	expectAuth(t, filepath.Join(abs, "server", "auth-result"), "ok")
	note("limit-renewed")
	now := time.Now().Unix()
	expired, closed, err := server.EnforceLimit(name, Limit{Now: now, Deadline: now})
	if err != nil || !closed || expired.UploadBytes < final.UploadBytes || expired.DownloadBytes < final.DownloadBytes {
		t.Fatal("expiry did not close the session")
	}
	waitSession(t, server, name, false, 8*time.Second)
	if advanced, err := accounting.Advance(&final, expired); err != nil || advanced.Stale || advanced.Credit.UploadBytes < 0 || advanced.Credit.DownloadBytes < 0 {
		t.Fatal("expiry usage went backwards")
	}
	stored, err := server.RecordedUsage(name)
	if err != nil || stored.UploadBytes < final.UploadBytes || stored.DownloadBytes < final.DownloadBytes || stored.Terminal {
		t.Fatal("the expiry sample was not stored")
	}
	note("limit-expiry")
	stopSink()
	again.Stop()
	server.Stop()

	if !bytes.Equal(quietFile(filepath.Join(abs, "server", "passwords")), accountFile) {
		t.Fatal("the account secret was removed")
	}
	if !bytes.Equal(quietFile(filepath.Join(product, "passwords")), beforePasswords) {
		t.Fatal("installed directory changed")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service"), beforePanel) {
		t.Fatal("panel restarted")
	}
	if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service"), beforeNode) {
		t.Fatal("local node restarted")
	}
	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") || len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("host network changed")
	}
	_ = exec.Command("ip", "netns", "delete", "ovpnns1").Run()
	for linkName := range linkSet() {
		if _, ok := beforeLinks[linkName]; ok {
			continue
		}
		if strings.HasPrefix(linkName, "ovtn") || strings.HasPrefix(linkName, "tun") {
			_ = exec.Command("ip", "link", "delete", "dev", linkName).Run()
		}
	}
	for linkName := range linkSet() {
		if _, ok := beforeLinks[linkName]; !ok {
			t.Fatal("a test device remained")
		}
	}
}

func waitTunnelAddress(dev, prefix string) bool {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if bytes.Contains(commandBytes("ip", "-o", "addr", "show", "dev", dev), []byte(prefix)) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func isolateAdmitServer(t *testing.T) {
	t.Helper()
	if exec.Command("ip", "netns", "add", "ovpnns1").Run() != nil {
		t.Fatal("test namespace was not created")
	}
	if exec.Command("ip", "link", "set", "ovtnad0", "netns", "ovpnns1").Run() != nil {
		t.Fatal("server tunnel was not isolated")
	}
	if exec.Command("ip", "netns", "exec", "ovpnns1", "ip", "link", "set", "ovtnad0", "up").Run() != nil {
		t.Fatal("server tunnel did not come up")
	}
	if exec.Command("ip", "netns", "exec", "ovpnns1", "ip", "addr", "replace", "10.77.33.1/24", "dev", "ovtnad0").Run() != nil {
		t.Fatal("server tunnel has no address")
	}
}

func startAdmitSink(t *testing.T) func() {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command("ip", "netns", "exec", "ovpnns1", exe, "-test.run=^$", "--", "--apd-ovpn-sink")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "APADANA_OVPN_SINK=10.77.33.1:19077"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		t.Fatal("usage sink did not start")
	}
	stop := func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	t.Cleanup(stop)
	ready := make(chan struct{})
	go func() {
		line, readErr := bufio.NewReader(stdout).ReadString('\n')
		if readErr == nil && line == "ready\n" {
			close(ready)
		}
	}()
	select {
	case <-ready:
		return stop
	case <-time.After(5 * time.Second):
		stop()
		t.Fatal("usage sink did not listen")
		return stop
	}
}

func sendAdmitUpload(t *testing.T) {
	t.Helper()
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("10.77.33.2")}, &net.UDPAddr{IP: net.ParseIP("10.77.33.1"), Port: 19077})
	if err != nil {
		t.Fatal("usage sender did not bind")
	}
	defer conn.Close()
	payload := bytes.Repeat([]byte{1}, 1000)
	for i := 0; i < 40; i++ {
		if _, err = conn.Write(payload); err != nil {
			t.Fatal("usage payload was not sent")
		}
	}
}

func copyAdmitClient(t *testing.T, src, dst string) {
	t.Helper()
	if os.MkdirAll(dst, 0700) != nil {
		t.Fatal("fixture")
	}
	profile, err := os.ReadFile(filepath.Join(src, "profile.ovpn"))
	secret, secretErr := os.ReadFile(filepath.Join(src, "auth.txt"))
	if err != nil || secretErr != nil || writePrivate(filepath.Join(dst, "profile.ovpn"), profile, 0600) != nil || writePrivate(filepath.Join(dst, "auth.txt"), secret, 0600) != nil {
		clear(secret)
		t.Fatal("fixture")
	}
	clear(secret)
}
