//go:build linux

package localnode

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/protocols/openvpn"
)

func TestOpenVPNDecisionClosesTheSupervisedSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn service test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	for _, name := range []string{"ovtndv0", "ovtndv1"} {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	beforeUnit := unitFacts("openvpn.service")
	if unexpectedOpenVPN() || unitActive("openvpn@server.service") {
		t.Fatal("a distro OpenVPN process is running")
	}
	beforeDistro := dirNames("/etc/openvpn")
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	panelStamp := serviceStamp("apadana-panel.service")
	nodeStamp := serviceStamp("apadana-local-node.service")
	productBefore := productSocket()
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "delete", "dev", "ovtndv0").Run()
		_ = exec.Command("ip", "link", "delete", "dev", "ovtndv1").Run()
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
	defer clearBytes(password)

	one := int64(1)
	if err = enforceSupervisedOpenVPN(context.Background(), []wgipc.OpenVPNLimit{{Name: client.ResourceID, Now: time.Now().Unix(), Deadline: time.Now().Unix()}}, false); !errors.Is(err, wgipc.ErrOpenVPNAbsent) {
		t.Fatal("a missing service invented a close")
	}
	root := t.TempDir()
	journal := filepath.Join(root, "local-node")
	serverDir := filepath.Join(root, "openvpn")
	port := freeUDPPort(t)
	settings := openvpn.Settings{Address: "127.0.0.1", Port: port, Device: "ovtndv0", Network: "10.77.31.0", Mask: "255.255.255.0"}
	if err = openvpn.WriteService(serverDir, leaf, []openvpn.Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go superviseOpenVPN(ctx, journal)
	if !waitAttached(15 * time.Second) {
		t.Fatal("the local node did not start OpenVPN")
	}
	liveDir := filepath.Join(root, "live")
	if err = writeClient(liveDir, "ovtndv1", port, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password); err != nil {
		t.Fatal("fixture")
	}
	live := launchClient(t, bin, liveDir)
	defer stopProcess(live, "ovtndv1")
	if !waitSession(client.ResourceID, true, 15*time.Second) {
		t.Fatal("admitted client had no session")
	}
	note("decision-open")
	now := time.Now().Unix()
	partial := []wgipc.OpenVPNLimit{{Name: client.ResourceID, Volume: &one, Now: now, CutoffUpload: &one}}
	if err = enforceSupervisedOpenVPN(context.Background(), partial, false); !errors.Is(err, wireguardexec.ErrInvalid) || !waitSession(client.ResourceID, true, 2*time.Second) {
		t.Fatal("a partial usage fence closed the session")
	}
	closed := []wgipc.OpenVPNLimit{{Name: client.ResourceID, Now: now, Deadline: now}}
	if err = enforceSupervisedOpenVPN(context.Background(), closed, false); err != nil || !waitSession(client.ResourceID, false, 8*time.Second) {
		t.Fatal("the panel decision left the session up")
	}
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	stored, readErr := os.ReadFile(filepath.Join(serverDir, "passwords"))
	if heldErr != nil || readErr != nil || string(held) != client.ResourceID+"\n" || !bytes.Contains(stored, password) {
		t.Fatal("the decision removed the credential")
	}
	note("decision-closed")
	cancel()
	stopProcess(live, "ovtndv1")
	if !waitDetached(5 * time.Second) {
		t.Fatal("the local node left OpenVPN running")
	}
	deadline := time.Now().Add(3 * time.Second)
	for unexpectedOpenVPN() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if unexpectedOpenVPN() {
		t.Fatal("a test OpenVPN process remained")
	}
	if unitActive("openvpn@server.service") {
		t.Fatal("the distro template unit started")
	}
	if unitFacts("openvpn.service") != beforeUnit {
		t.Fatal("the distro OpenVPN unit changed")
	}
	if !sameNames(beforeDistro, dirNames("/etc/openvpn")) {
		t.Fatal("the distro OpenVPN directory changed")
	}
	if !bytes.Equal(commandBytes("ip", "route", "show", "default"), beforeRoute) || !bytes.Equal(commandBytes("ip", "route", "show", "dev", "apdwg0"), beforeWG) {
		t.Fatal("host route changed")
	}
	if !deviceUp("apdwg0") || linkExists("ovtndv0") || linkExists("ovtndv1") {
		t.Fatal("the test left a device")
	}
	if panelStamp != "" && serviceStamp("apadana-panel.service") != panelStamp {
		t.Fatal("the panel process restarted")
	}
	if nodeStamp != "" && serviceStamp("apadana-local-node.service") != nodeStamp {
		t.Fatal("the local node restarted")
	}
	if productBefore && !productSocket() {
		t.Fatal("the supervised product process stopped")
	}
	if productBefore {
		note("product-supervised")
	}
}

func serviceStamp(unit string) string {
	out, err := exec.Command("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", unit).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func productSocket() bool {
	info, err := os.Stat("/var/lib/apadana/openvpn/mgmt.sock")
	return err == nil && info.Mode()&os.ModeSocket != 0
}
