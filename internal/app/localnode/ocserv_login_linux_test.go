//go:build linux

package localnode

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/ocservservice"
	"apadana.local/apadana/internal/protocols/ocserv"
)

func TestProductListenerAdmitsTheStoredPassword(t *testing.T) {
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
	decoyName := "55555555-5555-4555-8555-555555555555"
	storedName := "33333333-3333-4333-8333-333333333333"
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	decoyPlain := sealedPassword(t, key, decoyName, "66666666-6666-4666-8666-666666666666")
	defer clearBytes(decoyPlain)
	storedPlain := sealedPassword(t, key, storedName, "44444444-4444-4444-8444-444444444444")
	defer clearBytes(storedPlain)
	root := t.TempDir()
	journal := filepath.Join(root, "local-node")
	serverDir := filepath.Join(root, "ocserv")
	loopDir := filepath.Join(root, "loop")
	if err := ocserv.WriteService(loopDir, decoyName, decoyPlain, ocserv.Settings{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}); err != nil {
		t.Fatal("temporary service was not written")
	}
	if err := ocserv.ApplyLogins(loopDir, []ocserv.Login{{Name: storedName, Password: storedPlain}}); err == nil {
		t.Fatal("a loopback listener accepted the stored password")
	}
	if err := ocserv.WriteService(serverDir, decoyName, decoyPlain, listen); err != nil {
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
	if err := ocserv.ApplyLogins(serverDir, []ocserv.Login{{Name: storedName, Password: storedPlain}}); err != nil {
		t.Fatal("the stored password was not written")
	}
	pin := certPin(t, filepath.Join(serverDir, "server.crt"))
	if !clientAdmitted(t, storedName, storedPlain, pin, listen.Port) {
		t.Fatal("the stored password was not admitted")
	}
	if clientAdmitted(t, decoyName, decoyPlain, pin, listen.Port) {
		t.Fatal("the replaced password was admitted")
	}
	body, err := os.ReadFile(filepath.Join(serverDir, "passwd"))
	conf, confErr := os.ReadFile(filepath.Join(serverDir, "ocserv.conf"))
	if err != nil || confErr != nil || bytes.Contains(body, storedPlain) || bytes.Contains(body, decoyPlain) || bytes.Contains(conf, storedPlain) || bytes.Contains(conf, decoyPlain) {
		clear(body)
		t.Fatal("the listener stored the password in the clear")
	}
	clear(body)
	cancel()
	if !waitListenerGone(listen.Port, 5*time.Second) {
		t.Fatal("the local node left the listener running")
	}
}

func sealedPassword(t *testing.T, key [32]byte, resource, passwordID string) []byte {
	t.Helper()
	material := ocserv.Material{
		KeyID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: resource, PasswordID: passwordID,
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: 1_700_000_123,
	}
	sealed, err := ocserv.Issue(key, material, rand.Reader)
	if err != nil {
		t.Fatal("password was not sealed")
	}
	plain, err := ocserv.OpenPassword(key, material, sealed)
	if err != nil {
		t.Fatal("stored password did not open")
	}
	return plain
}

func clientAdmitted(t *testing.T, username string, password []byte, pin string, port int) bool {
	t.Helper()
	cmd := exec.Command("openconnect", "--protocol=anyconnect", "--user="+username, "--passwd-on-stdin", "--no-dtls", "--script=/bin/true", "--servercert", "pin-sha256:"+pin, "127.0.0.1:"+strconv.Itoa(port))
	var buf bytes.Buffer
	cmd.Stdin = bytes.NewReader(append(append([]byte(nil), password...), '\n'))
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatal("client did not start")
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	deadline := time.Now().Add(8 * time.Second)
	admitted := false
	for time.Now().Before(deadline) {
		if bytes.Contains(buf.Bytes(), []byte("Configured as")) {
			admitted = true
			break
		}
		select {
		case <-done:
			deadline = time.Now()
		default:
			time.Sleep(50 * time.Millisecond)
		}
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	if bytes.Contains(buf.Bytes(), password) {
		clearBytes(buf.Bytes())
		t.Fatal("the client output contained the password")
	}
	clearBytes(buf.Bytes())
	return admitted
}
