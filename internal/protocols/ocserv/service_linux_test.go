//go:build linux

package ocserv

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProductDirectoryCanStartWithoutBeingWritten(t *testing.T) {
	if !runnableDirectory("/var/lib/apadana/ocserv") || runnableDirectory("/var/lib/apadana/openvpn") || runnableDirectory("/etc/ocserv") || runnableDirectory("/etc/openvpn") {
		t.Fatal("the product listener guard changed")
	}
	if err := WriteService("/var/lib/apadana/ocserv", testMaterial().ResourceID, bytes.Repeat([]byte("a"), passwordLength), Settings{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}); err == nil {
		t.Fatal("the product directory was written")
	}
	if err := WriteService("/var/lib/apadana/ocserv", testMaterial().ResourceID, bytes.Repeat([]byte("a"), passwordLength), ProductSettings()); err == nil {
		t.Fatal("the product directory was written")
	}
	if _, err := os.Stat("/var/lib/apadana/ocserv"); err == nil {
		t.Fatal("the product directory was created")
	}
}

func TestClientFileAdmitsOnATemporaryService(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: ocserv profile test needs root")
	}
	for _, name := range []string{"ocserv", "ocpasswd", "openconnect", "ip"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatal("ocserv tools are missing")
		}
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Fatal("tun device is missing")
	}
	product := "/var/lib/apadana/openvpn/passwords"
	beforePasswords := fileSize(product)
	beforeRoute := commandText("ip", "route", "show", "default")
	beforePanel := commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "delete", "dev", "ocstmp0").Run()
		if fileSize(product) != beforePasswords || commandText("ip", "route", "show", "default") != beforeRoute || commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service") != beforePanel || commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service") != beforeNode {
			t.Errorf("the temporary service changed the installed panel or route")
		}
	})
	if !runnableDirectory("/var/lib/apadana/ocserv") || runnableDirectory("/var/lib/apadana/openvpn") || runnableDirectory("/etc/ocserv") {
		t.Fatal("the product listener guard changed")
	}
	if reservedDirectory("/var/lib/apadana/openvpn") {
		if err := WriteService("/var/lib/apadana/openvpn", testMaterial().ResourceID, bytes.Repeat([]byte("a"), passwordLength), Settings{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}); err == nil {
			t.Fatal("the installed OpenVPN directory was accepted")
		}
	}
	port := freePort(t)
	key := testKey()
	material := testMaterial()
	sealed, err := Issue(key, material, rand.Reader)
	if err != nil {
		t.Fatal("password was not sealed")
	}
	plain, err := OpenPassword(key, material, sealed)
	if err != nil {
		t.Fatal("password did not open")
	}
	defer clear(plain)
	profile, err := ClientFile(key, material, sealed, "127.0.0.1", port)
	if err != nil {
		t.Fatal("profile was not rendered")
	}
	config, secret := profile.Config(), profile.Password()
	defer clear(config)
	defer clear(secret)
	if bytes.Contains(config, plain) || !bytes.Contains(secret, plain) {
		t.Fatal("profile did not separate the password")
	}
	dir := t.TempDir()
	serverDir := filepath.Join(dir, "server")
	settings := Settings{Address: "127.0.0.1", Port: port, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}
	if err = WriteService(serverDir, material.ResourceID, plain, settings); err != nil {
		t.Fatal("temporary service was not written")
	}
	running, err := Start(serverDir, port)
	if err != nil {
		t.Fatal("temporary service did not start")
	}
	defer running.Stop()
	if !loopbackOnly(port) {
		t.Fatal("temporary service listened beyond loopback")
	}
	pin := certificatePin(t, filepath.Join(serverDir, "server.crt"))
	if !admit(t, material.ResourceID, plain, pin, port) {
		t.Fatal("sealed account was not admitted")
	}
	wrong := append([]byte(nil), plain...)
	wrong[0] = passwordAlphabet[(int(wrong[0])+1)%len(passwordAlphabet)]
	if bytes.Equal(wrong, plain) || admit(t, material.ResourceID, wrong, pin, port) {
		clear(wrong)
		t.Fatal("a wrong password was admitted")
	}
	clear(wrong)
}

func TestSharedVolumeEndsTheTemporarySession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: ocserv profile test needs root")
	}
	for _, name := range []string{"ocserv", "ocpasswd", "openconnect", "occtl", "ip"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatal("ocserv tools are missing")
		}
	}
	product := "/var/lib/apadana/openvpn/passwords"
	ocservDir := "/var/lib/apadana/ocserv"
	beforePasswords := fileSize(product)
	beforeRoute := commandText("ip", "route", "show", "default")
	beforePanel := commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	if _, err := os.Stat(ocservDir); err == nil {
		t.Fatal("the product directory already exists")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "delete", "dev", "ocstmp0").Run()
		if _, err := os.Stat(ocservDir); err == nil {
			t.Errorf("the temporary service created the product directory")
		}
		if fileSize(product) != beforePasswords || commandText("ip", "route", "show", "default") != beforeRoute || commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service") != beforePanel || commandText("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service") != beforeNode {
			t.Errorf("the temporary service changed the installed panel or route")
		}
		enabled, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
		if !strings.Contains(string(enabled), "masked") {
			t.Errorf("the distro ocserv unit changed")
		}
	})
	port := freePort(t)
	key := testKey()
	material := testMaterial()
	sealed, err := Issue(key, material, rand.Reader)
	if err != nil {
		t.Fatal("password was not sealed")
	}
	plain, err := OpenPassword(key, material, sealed)
	if err != nil {
		t.Fatal("stored password did not open")
	}
	defer clear(plain)
	dir := t.TempDir()
	serverDir := filepath.Join(dir, "server")
	settings := Settings{Address: "127.0.0.1", Port: port, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}
	if err = WriteService(serverDir, material.ResourceID, plain, settings); err != nil {
		t.Fatal("temporary service was not written")
	}
	running, err := Start(serverDir, port)
	if err != nil {
		t.Fatal("temporary service did not start")
	}
	defer running.Stop()
	pin := certificatePin(t, filepath.Join(serverDir, "server.crt"))
	client := startClient(t, material.ResourceID, plain, pin, port)
	defer client.stop(t, plain)
	wide := int64(100000000)
	one := int64(1)
	if _, closed, err := running.EnforceLimit(material.ResourceID, Limit{Volume: &wide, Now: time.Now().Unix()}); err != nil || closed {
		t.Fatal("an open volume closed the account")
	}
	if _, closed, err := running.EnforceLimit(material.ResourceID, Limit{Volume: &wide, Now: time.Now().Unix(), CutoffUpload: &one}); err == nil || closed {
		t.Fatal("a partial reset fence closed the account")
	}
	held, err := clientHeld(serverDir, material.ResourceID)
	if err != nil || held {
		t.Fatal("a partial fence held the account")
	}
	volume := int64(100)
	sample, closed, err := running.EnforceLimit(material.ResourceID, Limit{Volume: &volume, OtherUpload: volume, Now: time.Now().Unix()})
	if err != nil || !closed || sample.Terminal || sample.Sequence < 1 || sample.UploadBytes < 0 || sample.DownloadBytes < 0 {
		t.Fatal("the shared volume left the session up")
	}
	waitDown(t, running, material.ResourceID)
	if configured(t, material.ResourceID, plain, pin, port) {
		t.Fatal("a held account was admitted")
	}
	waitDown(t, running, material.ResourceID)
	if _, closed, err = running.EnforceLimit(material.ResourceID, Limit{Now: time.Now().Unix()}); err != nil || closed {
		t.Fatal("renewal stayed closed")
	}
	renewed := startClient(t, material.ResourceID, plain, pin, port)
	defer renewed.stop(t, plain)
	now := time.Now().Unix()
	again, closed, err := running.EnforceLimit(material.ResourceID, Limit{Now: now, Deadline: now})
	if err != nil || !closed || again.UploadBytes < sample.UploadBytes || again.DownloadBytes < sample.DownloadBytes || again.Terminal {
		t.Fatal("the deadline left the session up")
	}
	waitDown(t, running, material.ResourceID)
	if configured(t, material.ResourceID, plain, pin, port) {
		t.Fatal("an expired account was admitted")
	}
}

type clientProc struct {
	cmd  *exec.Cmd
	buf  bytes.Buffer
	done chan struct{}
}

func startClient(t *testing.T, username string, password []byte, pin string, port int) *clientProc {
	t.Helper()
	proc := &clientProc{done: make(chan struct{})}
	proc.cmd = exec.Command("openconnect", "--protocol=anyconnect", "--user="+username, "--passwd-on-stdin", "--no-dtls", "--script=/bin/true", "--servercert", "pin-sha256:"+pin, "127.0.0.1:"+strconv.Itoa(port))
	proc.cmd.Stdin = bytes.NewReader(append(append([]byte(nil), password...), '\n'))
	proc.cmd.Stdout = &proc.buf
	proc.cmd.Stderr = &proc.buf
	if err := proc.cmd.Start(); err != nil {
		t.Fatal("client did not start")
	}
	go func() {
		_ = proc.cmd.Wait()
		close(proc.done)
	}()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if bytes.Contains(proc.buf.Bytes(), []byte("Configured as")) {
			if bytes.Contains(proc.buf.Bytes(), password) {
				clear(proc.buf.Bytes())
				_ = proc.cmd.Process.Kill()
				t.Fatal("the client output contained the password")
			}
			return proc
		}
		select {
		case <-proc.done:
			if bytes.Contains(proc.buf.Bytes(), password) {
				clear(proc.buf.Bytes())
			}
			t.Fatal("stored password was not admitted")
		default:
			time.Sleep(100 * time.Millisecond)
		}
	}
	_ = proc.cmd.Process.Kill()
	t.Fatal("stored password was not admitted")
	return nil
}

func (c *clientProc) stop(t *testing.T, password []byte) {
	t.Helper()
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	_ = c.cmd.Process.Kill()
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
	}
	if bytes.Contains(c.buf.Bytes(), password) {
		clear(c.buf.Bytes())
		t.Error("the client output contained the password")
		return
	}
	clear(c.buf.Bytes())
}

func configured(t *testing.T, username string, password []byte, pin string, port int) bool {
	t.Helper()
	out := clientOutput(t, username, password, pin, port)
	defer clear(out)
	return bytes.Contains(out, []byte("Configured as"))
}

func waitDown(t *testing.T, running *Running, name string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		present, err := running.sessionPresent(name)
		if err != nil {
			t.Fatal("the session could not be read")
		}
		if !present {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the closed session stayed up")
}

func admit(t *testing.T, username string, password []byte, pin string, port int) bool {
	t.Helper()
	out := clientOutput(t, username, password, pin, port)
	defer clear(out)
	return bytes.Contains(out, []byte("Configured as")) || bytes.Contains(out, []byte("Session authentication complete"))
}

func clientOutput(t *testing.T, username string, password []byte, pin string, port int) []byte {
	t.Helper()
	cmd := exec.Command("openconnect", "--protocol=anyconnect", "--user="+username, "--passwd-on-stdin", "--no-dtls", "--script=/bin/true", "--servercert", "pin-sha256:"+pin, "127.0.0.1:"+strconv.Itoa(port))
	cmd.Stdin = bytes.NewReader(append(append([]byte(nil), password...), '\n'))
	timer := time.AfterFunc(12*time.Second, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	defer timer.Stop()
	out, _ := cmd.CombinedOutput()
	if bytes.Contains(out, password) {
		clear(out)
		t.Fatal("the client output contained the password")
	}
	return out
}

func certificatePin(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("certificate was not written")
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal("certificate was not written")
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func freePort(t *testing.T) int {
	t.Helper()
	for range 8 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal("no free port")
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if port < 1024 || port > 65534 || forbiddenPort(port) || forbiddenPort(port+1) {
			continue
		}
		udp, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(port+1))
		if err != nil {
			continue
		}
		udp.Close()
		return port
	}
	t.Fatal("no free port")
	return 0
}

func loopbackOnly(port int) bool {
	raw, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false
	}
	needle := ":" + upperHex(port)
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[1], needle) {
			continue
		}
		if !strings.HasPrefix(fields[1], "0100007F:") {
			return false
		}
		found = true
	}
	return found
}

func upperHex(port int) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[(port>>12)&15], digits[(port>>8)&15], digits[(port>>4)&15], digits[port&15]})
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return info.Size()
}

func commandText(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}
