//go:build linux

package localnode

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/panel/ocservservice"
	"apadana.local/apadana/internal/protocols/ocserv"
)

func TestOcservDirectoryStaysBesideTheJournal(t *testing.T) {
	dir, ok := ocservDir("/var/lib/apadana/local-node")
	if !ok || dir != "/var/lib/apadana/ocserv" {
		t.Fatal("the local node directory was not the product directory")
	}
	if _, ok = ocservDir("/etc/ocserv/local-node"); ok {
		t.Fatal("the distro directory was accepted")
	}
	if _, ok = ocservDir("/var/lib/apadana/openvpn/local-node"); ok {
		t.Fatal("the openvpn directory was accepted")
	}
}

func TestProductListenerClosesTheSupervisedSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: ocserv service test needs root")
	}
	for _, name := range []string{"ocserv", "ocpasswd", "openconnect", "occtl", "ip"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatal("ocserv tools are missing")
		}
	}
	if linkExists("ocstmp0") || linkExists("apocs0") {
		t.Fatal("test device was already present")
	}
	listen := ocserv.ProductSettings()
	if listenerOpen(listen.Port) {
		t.Fatal("the product port is already open")
	}
	product := ocservservice.Directory
	if _, err := os.Stat(product); err == nil {
		t.Fatal("the product directory already exists")
	}
	passwords := "/var/lib/apadana/openvpn/passwords"
	beforePasswords := fileSize(passwords)
	beforeRoute := commandBytes("ip", "route", "show", "default")
	panelStamp := serviceStamp("apadana-panel.service")
	nodeStamp := serviceStamp("apadana-local-node.service")
	enabled, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
	if !bytes.Contains(enabled, []byte("masked")) {
		t.Fatal("the distro ocserv unit is not masked")
	}
	if !deviceUp("apdwg0") || !deviceUp("apovpn0") {
		t.Fatal("an installed tunnel is down")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "delete", "dev", "ocstmp0").Run()
		_ = exec.Command("ip", "link", "delete", "dev", "apocs0").Run()
		if !waitListenerGone(listen.Port, 3*time.Second) {
			t.Errorf("the product listener stayed open")
		}
		if _, err := os.Stat(product); err == nil {
			t.Errorf("the supervised service created the product directory")
		}
		if fileSize(passwords) != beforePasswords || !bytes.Equal(commandBytes("ip", "route", "show", "default"), beforeRoute) {
			t.Errorf("the supervised service changed the installed panel or route")
		}
		if panelStamp != "" && serviceStamp("apadana-panel.service") != panelStamp {
			t.Errorf("the panel process restarted")
		}
		if nodeStamp != "" && serviceStamp("apadana-local-node.service") != nodeStamp {
			t.Errorf("the local node restarted")
		}
		again, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
		if !bytes.Contains(again, []byte("masked")) {
			t.Errorf("the distro ocserv unit changed")
		}
		if !deviceUp("apdwg0") || !deviceUp("apovpn0") {
			t.Errorf("an installed tunnel is down")
		}
	})
	name := "33333333-3333-4333-8333-333333333333"
	if err := enforceSupervisedOcserv(context.Background(), []wgipc.OcservLimit{{Name: name, Now: time.Now().Unix(), Deadline: time.Now().Unix()}}, false); !errors.Is(err, wgipc.ErrOcservAbsent) {
		t.Fatal("a missing service invented a close")
	}
	root := t.TempDir()
	journal := filepath.Join(root, "local-node")
	serverDir := filepath.Join(root, "ocserv")
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	material := ocserv.Material{
		KeyID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: name, PasswordID: "44444444-4444-4444-8444-444444444444",
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: 1_700_000_000,
	}
	sealed, err := ocserv.Issue(key, material, rand.Reader)
	if err != nil {
		t.Fatal("password was not sealed")
	}
	plain, err := ocserv.OpenPassword(key, material, sealed)
	if err != nil {
		t.Fatal("stored password did not open")
	}
	defer clearBytes(plain)
	loopPort := freeLoopbackPort(t)
	if err = ocserv.WriteService(serverDir, name, plain, ocserv.Settings{Address: "127.0.0.1", Port: loopPort, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}); err != nil {
		t.Fatal("temporary service was not written")
	}
	loopCtx, loopCancel := context.WithCancel(context.Background())
	go superviseOcserv(loopCtx, journal)
	time.Sleep(400 * time.Millisecond)
	loopCancel()
	if ocservservice.Attached() != nil || linkExists("ocstmp0") {
		t.Fatal("a loopback listener was started")
	}
	_ = os.RemoveAll(serverDir)
	if err = ocserv.WriteService(serverDir, name, plain, listen); err != nil {
		t.Fatal("the product listener was not written")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go superviseOcserv(ctx, journal)
	if !waitOcserv(15 * time.Second) {
		t.Fatal("the local node did not start the listener")
	}
	if !publicListen(listen.Port) {
		t.Fatal("the listener was not on the server interfaces")
	}
	port := listen.Port
	pin := certPin(t, filepath.Join(serverDir, "server.crt"))
	client := startAnyConnect(t, name, plain, pin, port)
	defer stopAnyConnect(client)
	if !waitOcservUser(serverDir, name, true, 3*time.Second) {
		t.Fatal("admitted client had no session")
	}
	now := time.Now().Unix()
	one := int64(1)
	partial := []wgipc.OcservLimit{{Name: name, Volume: &one, Now: now, CutoffUpload: &one}}
	if err = enforceSupervisedOcserv(context.Background(), partial, false); !errors.Is(err, wireguardexec.ErrInvalid) || !waitOcservUser(serverDir, name, true, 2*time.Second) {
		t.Fatal("a partial usage fence closed the session")
	}
	closed := []wgipc.OcservLimit{{Name: name, Now: now, Deadline: now}}
	if err = enforceSupervisedOcserv(context.Background(), closed, false); err != nil || !waitOcservUser(serverDir, name, false, 4*time.Second) {
		t.Fatal("the panel decision left the session up")
	}
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	stored, readErr := os.ReadFile(filepath.Join(serverDir, "passwd"))
	conf, confErr := os.ReadFile(filepath.Join(serverDir, "ocserv.conf"))
	if heldErr != nil || readErr != nil || confErr != nil || string(held) != name+"\n" || bytes.Contains(stored, plain) || bytes.Contains(conf, plain) {
		t.Fatal("the decision changed the stored password")
	}
	cancel()
	if !waitListenerGone(listen.Port, 5*time.Second) {
		t.Fatal("the local node left the listener running")
	}
}

func waitOcserv(limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if ocservservice.Attached() != nil {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func waitOcservUser(dir, name string, want bool, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if ocservUser(dir, name) == want {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func ocservUser(dir, name string) bool {
	out, err := exec.Command("occtl", "-n", "-j", "-s", filepath.Join(dir, "occtl.sock"), "show", "user", name).CombinedOutput()
	if err != nil {
		return false
	}
	return bytes.Contains(out, []byte(`"Username"`))
}

func publicListen(port int) bool {
	return hasListen("/proc/net/tcp", port, "00000000:", "0A") && hasListen("/proc/net/udp", port, "00000000:", "07") && !hasListen("/proc/net/tcp", port, "0100007F:", "0A") && !hasListen("/proc/net/udp", port, "0100007F:", "07")
}

func listenerOpen(port int) bool {
	return hasListen("/proc/net/tcp", port, "00000000:", "0A") || hasListen("/proc/net/tcp", port, "0100007F:", "0A") || hasListen("/proc/net/udp", port, "00000000:", "07") || hasListen("/proc/net/udp", port, "0100007F:", "07")
}

func hasListen(path string, port int, address, state string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	needle := ":" + upperHexPort(port)
	for _, line := range bytes.Split(raw, []byte("\n")) {
		fields := bytes.Fields(line)
		if len(fields) < 4 || !bytes.HasSuffix(fields[1], []byte(needle)) {
			continue
		}
		if bytes.HasPrefix(fields[1], []byte(address)) && bytes.Equal(fields[3], []byte(state)) {
			return true
		}
	}
	return false
}

func waitListenerGone(port int, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		if ocservservice.Attached() == nil && !linkExists("apocs0") && !listenerOpen(port) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func upperHexPort(port int) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[(port>>12)&15], digits[(port>>8)&15], digits[(port>>4)&15], digits[port&15]})
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	for range 8 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal("no free port")
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		productPort := ocserv.ProductSettings().Port
		if port < 1024 || port > 65534 || port == 443 || port == 8443 || port == 41194 || port == 51820 || port == productPort || port+1 == 443 || port+1 == 8443 || port+1 == 41194 || port+1 == 51820 || port+1 == productPort {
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

func certPin(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("certificate was not written")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("certificate was not written")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal("certificate was not written")
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func startAnyConnect(t *testing.T, username string, password []byte, pin string, port int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("openconnect", "--protocol=anyconnect", "--user="+username, "--passwd-on-stdin", "--no-dtls", "--script=/bin/true", "--servercert", "pin-sha256:"+pin, "127.0.0.1:"+strconv.Itoa(port))
	var buf bytes.Buffer
	cmd.Stdin = bytes.NewReader(append(append([]byte(nil), password...), '\n'))
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatal("client did not start")
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if bytes.Contains(buf.Bytes(), []byte("Configured as")) {
			if bytes.Contains(buf.Bytes(), password) {
				_ = cmd.Process.Kill()
				clearBytes(buf.Bytes())
				t.Fatal("the client output contained the password")
			}
			return cmd
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	clearBytes(buf.Bytes())
	t.Fatal("stored password was not admitted")
	return nil
}

func stopAnyConnect(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return info.Size()
}
