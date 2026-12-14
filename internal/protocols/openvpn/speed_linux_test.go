//go:build linux

package openvpn

import (
	"bytes"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestIngressNameStaysOffTheWireGuardDevice(t *testing.T) {
	name, ok := ingressName("apovpn0")
	if !ok || name != "ovpifb0" {
		t.Fatal("openvpn upload device was not chosen")
	}
	if _, ok = ingressName("apdwg0"); ok {
		t.Fatal("wireguard device was accepted")
	}
	if _, ok = ingressName("apd123"); ok {
		t.Fatal("wireguard helper was accepted")
	}
	name, ok = ingressName("ovtnspd0")
	if !ok || name != "iovtnspd0" {
		t.Fatal("temporary upload device was not chosen")
	}
}

func TestTemporaryAccountKeepsItsSpeed(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn speed test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = exec.LookPath("tc"); err != nil {
		t.Fatal("traffic control is not installed")
	}
	if _, err = exec.LookPath("ip"); err != nil {
		t.Fatal("traffic control is not installed")
	}
	const serverDevice = "ovtnspd0"
	const clientDevice = "ovtnspd1"
	const namespace = "ovpnns2"
	for _, device := range []string{serverDevice, clientDevice} {
		if linkExists(device) {
			t.Fatal("test device was already present")
		}
	}
	if bytes.Contains(commandBytes("ip", "netns", "list"), []byte(namespace)) {
		t.Fatal("test namespace was already present")
	}
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	beforeWGQueue := commandBytes("tc", "qdisc", "show", "dev", "apdwg0")
	beforeOpenVPNQueue := commandBytes("tc", "qdisc", "show", "dev", "apovpn0")
	beforePanel := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	beforePasswords := installedPasswordSize()
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "delete", "dev", "iovtnspd0").Run()
		_ = exec.Command("ip", "netns", "exec", namespace, "ip", "link", "delete", "dev", "iovtnspd0").Run()
		_ = exec.Command("ip", "netns", "delete", namespace).Run()
		deleteTestDevice(serverDevice)
		deleteTestDevice(clientDevice)
		if !bytes.Equal(commandBytes("tc", "qdisc", "show", "dev", "apdwg0"), beforeWGQueue) || !bytes.Equal(commandBytes("tc", "qdisc", "show", "dev", "apovpn0"), beforeOpenVPNQueue) {
			t.Error("product queue changed")
		}
		if installedPasswordSize() != beforePasswords {
			t.Error("installed password file changed")
		}
		if !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service"), beforePanel) || !bytes.Equal(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service"), beforeNode) {
			t.Error("panel or local node restarted")
		}
		assertRoute(t, beforeRoute, beforeWG)
	})

	now := time.Now().UTC()
	key := testKey(t)
	am, sm, cm := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	sealed, err := IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := OpenServer(key, sm, sealed)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClient(key, authority, am, cm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	cert, err := OpenCertificate(key, cm, issued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, cm, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)
	port := freeUDPPort(t)
	root := t.TempDir()
	serverDir := filepath.Join(root, "server")
	clientDir := filepath.Join(root, "client")
	settings := loopbackSettings()
	settings.Port = port
	settings.Device = serverDevice
	settings.Network = "10.77.44.0"
	settings.Mask = "255.255.255.0"
	if err = WriteService(serverDir, leaf, []Login{{Name: cm.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		t.Fatal("temporary daemon did not start")
	}
	defer server.Stop()
	if err = writeClient(clientDir, clientDevice, port, 2, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(cm.ResourceID), password, false); err != nil {
		t.Fatal("fixture")
	}
	client, err := begin(bin, clientDir, "client.conf")
	if err != nil {
		t.Fatal("client did not launch")
	}
	defer client.Stop()
	if client.WaitReady(15*time.Second) != nil {
		t.Fatal("client did not connect")
	}
	waitSession(t, server, cm.ResourceID, true, 8*time.Second)
	if !waitTunnelAddress(clientDevice, "10.77.44.2/") {
		t.Fatal("client tunnel had no address")
	}
	rate := int64(8)
	if err = server.ApplySpeeds([]SpeedLimit{{Name: cm.ResourceID, Kbps: &rate}}); err != nil {
		t.Fatal("speed was not applied")
	}
	if !bytes.Contains(commandBytes("tc", "filter", "show", "dev", serverDevice), []byte("classid 1:2c02")) {
		t.Fatal("speed was not installed")
	}
	if exec.Command("ip", "netns", "add", namespace).Run() != nil {
		t.Fatal("test namespace was not created")
	}
	if exec.Command("ip", "link", "set", serverDevice, "netns", namespace).Run() != nil {
		t.Fatal("server tunnel was not isolated")
	}
	if exec.Command("ip", "netns", "exec", namespace, "ip", "link", "set", serverDevice, "up").Run() != nil {
		t.Fatal("server tunnel did not come up")
	}
	if exec.Command("ip", "netns", "exec", namespace, "ip", "addr", "replace", "10.77.44.1/24", "dev", serverDevice).Run() != nil {
		t.Fatal("server tunnel has no address")
	}
	previous := tcCombined
	previousLink := linkCombined
	tcCombined = func(args ...string) ([]byte, error) {
		cmd := exec.Command("ip", append([]string{"netns", "exec", namespace, "tc"}, args...)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		return cmd.CombinedOutput()
	}
	linkCombined = func(args ...string) ([]byte, error) {
		cmd := exec.Command("ip", append([]string{"netns", "exec", namespace, "ip"}, args...)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		return cmd.CombinedOutput()
	}
	defer func() {
		tcCombined = previous
		linkCombined = previousLink
	}()
	if err = server.ApplySpeeds([]SpeedLimit{{Name: cm.ResourceID, Kbps: &rate}}); err != nil {
		t.Fatal("speed was not applied on the isolated tunnel")
	}
	if !bytes.Contains(commandBytes("ip", "netns", "exec", namespace, "tc", "filter", "show", "dev", serverDevice), []byte("classid 1:2c02")) {
		t.Fatal("speed was not installed on the isolated tunnel")
	}
	elapsed := receiveSpeedProbe(t, namespace)
	if elapsed < 6*time.Second {
		t.Fatal("shaped traffic was not limited")
	}
	if elapsed > 25*time.Second {
		t.Fatal("shaped traffic stalled")
	}
	if !bytes.Contains(commandBytes("ip", "netns", "exec", namespace, "tc", "filter", "show", "dev", "iovtnspd0"), []byte("classid 1:2c02")) {
		t.Fatal("upload speed was not installed")
	}
	upload := sendUploadProbe(t, namespace)
	if upload < 6*time.Second {
		t.Fatal("upload was not limited")
	}
	if upload > 25*time.Second {
		t.Fatal("upload stalled")
	}
}

func receiveSpeedProbe(t *testing.T, namespace string) time.Duration {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.77.44.2"), Port: 19078})
	if err != nil {
		t.Fatal("client tunnel did not accept traffic")
	}
	defer conn.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command("ip", "netns", "exec", namespace, exe, "-test.run=^$", "--", "--apd-ovpn-speed-send")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	started := time.Now()
	if cmd.Start() != nil {
		t.Fatal("speed sender did not start")
	}
	defer func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}()
	_ = conn.SetDeadline(started.Add(30 * time.Second))
	buf := make([]byte, 2048)
	got := 0
	for got < 12000 {
		n, readErr := conn.Read(buf)
		if readErr != nil {
			t.Fatal("shaped traffic did not arrive")
		}
		got += n
	}
	return time.Since(started)
}

func sendUploadProbe(t *testing.T, namespace string) time.Duration {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command("ip", "netns", "exec", namespace, exe, "-test.run=^$", "--", "--apd-ovpn-speed-recv")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	started := time.Now()
	if cmd.Start() != nil {
		t.Fatal("upload receiver did not start")
	}
	defer func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	if code := sendUploadPackets(); code != 0 {
		t.Fatal("upload sender did not finish")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal("upload did not arrive")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("upload did not arrive")
	}
	return time.Since(started)
}

func sendUploadPackets() int {
	local, err := net.ResolveUDPAddr("udp4", "10.77.44.2:0")
	remote, remoteErr := net.ResolveUDPAddr("udp4", "10.77.44.1:19079")
	if err != nil || remoteErr != nil {
		return 2
	}
	conn, err := net.DialUDP("udp4", local, remote)
	if err != nil {
		return 3
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	payload := bytes.Repeat([]byte{1}, 1000)
	for i := 0; i < 12; i++ {
		if _, err = conn.Write(payload); err != nil {
			return 4
		}
	}
	return 0
}

func receiveUploadPackets() int {
	addr, err := net.ResolveUDPAddr("udp4", "10.77.44.1:19079")
	if err != nil {
		return 2
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return 3
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 2048)
	got := 0
	for got < 12000 {
		n, readErr := conn.Read(buf)
		if readErr != nil {
			return 4
		}
		got += n
	}
	return 0
}

func sendSpeedProbe() int {
	local, err := net.ResolveUDPAddr("udp4", "10.77.44.1:0")
	remote, remoteErr := net.ResolveUDPAddr("udp4", "10.77.44.2:19078")
	if err != nil || remoteErr != nil {
		return 2
	}
	conn, err := net.DialUDP("udp4", local, remote)
	if err != nil {
		return 3
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	payload := bytes.Repeat([]byte{1}, 1000)
	for i := 0; i < 12; i++ {
		if _, err = conn.Write(payload); err != nil {
			return 4
		}
	}
	return 0
}
