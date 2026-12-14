//go:build linux

package localnode

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/ovpnaccess"
	"apadana.local/apadana/internal/panel/ovpnservice"
	"apadana.local/apadana/internal/protocols/openvpn"
)

const sandboxRoot = "/var/lib/apadana-ovpn-sandbox"

func TestOpenVPNUnitSandbox(t *testing.T) {
	if os.Getenv("APADANA_OVPN_SANDBOX") == "1" {
		runOpenVPNInsideNodeSandbox(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn service test needs root")
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Fatal("openvpn sandbox tools are missing")
	}
	if _, err := exec.LookPath("openvpn"); err != nil {
		t.Fatal("openvpn is not installed")
	}
	for _, name := range []string{"ovtnsb0", "ovtnsc0"} {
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
	installed := installedUnitBytes(t)
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	stopSandboxUnit("ovpn-sandbox-absent")
	stopSandboxUnit("ovpn-sandbox-test")
	_ = os.RemoveAll(sandboxRoot)
	t.Cleanup(func() {
		stopSandboxUnit("ovpn-sandbox-absent")
		stopSandboxUnit("ovpn-sandbox-test")
		_ = exec.Command("ip", "link", "delete", "dev", "ovtnsb0").Run()
		_ = exec.Command("ip", "link", "delete", "dev", "ovtnsc0").Run()
		_ = os.RemoveAll(sandboxRoot)
	})
	if sandboxRoot == "/var/lib/apadana" || strings.HasPrefix(sandboxRoot, "/var/lib/apadana/") || strings.Contains(sandboxRoot, "/etc/openvpn") {
		t.Fatal("the sandbox used a product or distro directory")
	}
	if _, err := runNodeSandbox(t, "ovpn-sandbox-absent", "-/var/lib/apadana-ovpn-absent-dir", "/bin/true"); err != nil {
		t.Fatal("a missing OpenVPN directory would stop the local node")
	}
	if _, err := os.Stat("/var/lib/apadana-ovpn-absent-dir"); !os.IsNotExist(err) {
		t.Fatal("the local node created an OpenVPN directory")
	}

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
	if err = os.MkdirAll(sandboxRoot, 0700); err != nil || os.Chmod(sandboxRoot, 0700) != nil {
		t.Fatal("fixture")
	}
	port := freeUDPPort(t)
	settings := openvpn.Settings{Address: "127.0.0.1", Port: port, Device: "ovtnsb0", Network: "10.77.23.0", Mask: "255.255.255.0"}
	serverDir := filepath.Join(sandboxRoot, "openvpn")
	if err = openvpn.WriteService(serverDir, leaf, []openvpn.Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	if err = writeClient(filepath.Join(serverDir, "client"), "ovtnsc0", port, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password); err != nil {
		t.Fatal("fixture")
	}
	copyExecutable(t, filepath.Join(sandboxRoot, "ovpn.test"))
	output, _ := runNodeSandbox(t, "ovpn-sandbox-test", serverDir, filepath.Join(sandboxRoot, "ovpn.test"), "-test.run", "^TestOpenVPNUnitSandbox$", "-test.count=1", "-test.timeout", "75s")
	result, resultErr := os.ReadFile(filepath.Join(serverDir, "sandbox-result"))
	if resultErr != nil {
		if reason := sandboxFailure(output); reason != "" {
			t.Fatal(reason)
		}
	}
	if resultErr != nil || !bytes.Contains(result, []byte("sandbox-attached\n")) {
		t.Fatal("the sandboxed local node did not supervise OpenVPN")
	}
	if !bytes.Contains(result, []byte("sandbox-open\n")) {
		t.Fatal("admitted client had no session")
	}
	if !bytes.Contains(result, []byte("sandbox-closed\n")) {
		t.Fatal("expiry did not close the session")
	}
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	stored, readErr := os.ReadFile(filepath.Join(serverDir, "passwords"))
	if heldErr != nil || readErr != nil || bytes.Contains(result, password) || string(held) != client.ResourceID+"\n" || bytes.Contains(held, []byte("44444444-4444-4444-8444-444444444444")) || !bytes.Contains(stored, password) {
		t.Fatal("the sandboxed local node removed the credential or closed a suspended account")
	}
	note("sandbox-open")
	note("sandbox-closed")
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
	if !sameUnitBytes(t, installed) || !deviceUp("apdwg0") || len(bytes.TrimSpace(commandBytes("ip", "route", "show", "10.77.23.0/24"))) != 0 || linkExists("ovtnsb0") || linkExists("ovtnsc0") {
		t.Fatal("the test left a route, a device, or changed the installed unit")
	}
}

func runOpenVPNInsideNodeSandbox(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn service test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	serverDir := filepath.Join(sandboxRoot, "openvpn")
	name := "33333333-3333-4333-8333-333333333333"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go superviseOpenVPN(ctx, filepath.Join(sandboxRoot, "local-node"))
	if !waitAttached(15 * time.Second) {
		t.Fatal("the local node did not start OpenVPN")
	}
	markSandbox("sandbox-attached")
	live := launchClient(t, bin, filepath.Join(serverDir, "client"))
	defer stopProcess(live, "ovtnsc0")
	if !waitSession(name, true, 15*time.Second) {
		t.Fatal("admitted client had no session")
	}
	markSandbox("sandbox-open")
	one := int64(1)
	now := time.Now().Unix()
	openAccount := ovpnaccess.Account{Name: name, Enabled: true, Active: true, Limit: openvpn.Limit{Volume: &one, Now: now, CutoffUpload: &one}}
	if ovpnaccess.Enforce(context.Background(), ovpnservice.Attached(), []ovpnaccess.Account{openAccount}) == nil {
		t.Fatal("a partial usage fence closed the session")
	}
	if !waitSession(name, true, 2*time.Second) {
		t.Fatal("a partial usage fence closed the session")
	}
	suspended := ovpnaccess.Account{Name: "44444444-4444-4444-8444-444444444444", Enabled: true, Active: false, Limit: openvpn.Limit{Now: now, Deadline: now}}
	openAccount.Limit = openvpn.Limit{Now: now, Deadline: now}
	if ovpnaccess.Enforce(context.Background(), ovpnservice.Attached(), []ovpnaccess.Account{suspended, openAccount}) != nil {
		t.Fatal("expiry did not close the session")
	}
	if !waitSession(name, false, 8*time.Second) {
		t.Fatal("session stayed up")
	}
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	if heldErr != nil || string(held) != name+"\n" || bytes.Contains(held, []byte(suspended.Name)) {
		t.Fatal("the sandboxed local node closed a suspended account")
	}
	markSandbox("sandbox-closed")
	cancel()
	stopProcess(live, "ovtnsc0")
	if !waitDetached(5 * time.Second) {
		t.Fatal("the local node left OpenVPN running")
	}
	_ = exec.Command("ip", "link", "delete", "dev", "ovtnsb0").Run()
}

func markSandbox(stage string) {
	switch stage {
	case "sandbox-attached", "sandbox-open", "sandbox-closed":
	default:
		return
	}
	file, err := os.OpenFile(filepath.Join(sandboxRoot, "openvpn", "sandbox-result"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = file.WriteString(stage + "\n")
	_ = file.Close()
}

func sandboxFailure(text string) string {
	switch {
	case strings.Contains(text, "Permission denied"):
		return "the sandbox could not execute"
	case strings.Contains(text, "No such file"):
		return "the sandbox could not see the prepared directory"
	case strings.Contains(text, "mount"):
		return "the sandbox mount was rejected"
	case strings.Contains(text, "already"):
		return "the sandbox unit was already present"
	default:
		return ""
	}
}

func runNodeSandbox(t *testing.T, unit, readWrite string, argv ...string) (string, error) {
	t.Helper()
	args := []string{
		"--wait", "--collect", "--unit=" + unit,
		"--property=Type=exec",
		"--property=User=root",
		"--property=WorkingDirectory=/",
		"--property=NoNewPrivileges=yes",
		"--property=PrivateTmp=yes",
		"--property=ProtectSystem=strict",
		"--property=ProtectHome=yes",
		"--property=ProtectKernelTunables=yes",
		"--property=ProtectControlGroups=yes",
		"--property=RestrictSUIDSGID=yes",
		"--property=LockPersonality=yes",
		"--property=UMask=0077",
		"--property=TasksMax=128",
		"--property=MemoryMax=768M",
		"--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETGID CAP_SETUID",
		"--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET",
		"--property=ReadWritePaths=" + readWrite,
		"--property=RuntimeMaxSec=90",
		"--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if unit == "ovpn-sandbox-test" {
		args = append(args, "--setenv=APADANA_OVPN_SANDBOX=1")
	}
	args = append(args, "--")
	args = append(args, argv...)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemd-run", args...)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	return output.String(), err
}

func stopSandboxUnit(name string) {
	if name != "ovpn-sandbox-absent" && name != "ovpn-sandbox-test" {
		return
	}
	_ = exec.Command("systemctl", "stop", name+".service").Run()
	_ = exec.Command("systemctl", "reset-failed", name+".service").Run()
}

func copyExecutable(t *testing.T, dest string) {
	t.Helper()
	src, err := os.Executable()
	if err != nil {
		t.Fatal("fixture")
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal("fixture")
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0700)
	if err != nil {
		t.Fatal("fixture")
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil || closeErr != nil || os.Chmod(dest, 0700) != nil {
		t.Fatal("fixture")
	}
}

func installedUnitBytes(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, path := range []string{"/etc/systemd/system/apadana-local-node.service", "/etc/systemd/system/apadana-panel.service"} {
		body, err := os.ReadFile(path)
		if err != nil || len(body) == 0 {
			t.Fatal("installed unit missing")
		}
		out[path] = body
	}
	return out
}

func sameUnitBytes(t *testing.T, before map[string][]byte) bool {
	t.Helper()
	for path, body := range before {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, body) {
			return false
		}
	}
	return true
}
