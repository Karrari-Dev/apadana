package openvpn

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func loopbackSettings() Settings {
	return Settings{Address: "127.0.0.1", Port: 11941, Device: "ovtnsrv0", Network: "10.77.20.0", Mask: "255.255.255.0"}
}

func TestProductListenerPushesTheDefaultRoute(t *testing.T) {
	product := serviceConfig(Settings{Address: "0.0.0.0", Port: 41194, Device: "apovpn0", Network: "10.71.0.0", Mask: "255.255.0.0"}, "/var/lib/apadana/openvpn", "/var/lib/apadana/openvpn/auth.sh")
	if !strings.Contains(product, internetLines()) || !strings.Contains(product, "\nduplicate-cn\n") || !strings.Contains(product, "\nreneg-sec 0\n") || !strings.Contains(product, "\nclient-connect "+filepath.Join("/var/lib/apadana/openvpn", "connect")+"\n") || !strings.Contains(product, "\nclient-disconnect "+filepath.Join("/var/lib/apadana/openvpn", "disconnect")+"\n") || strings.Contains(product, "auth-gen-token") || strings.Contains(product, "auth.txt") {
		t.Fatal("the product listener does not push the default route")
	}
	loop := serviceConfig(loopbackSettings(), "/tmp/ovpn", "/tmp/ovpn/auth.sh")
	if strings.Contains(loop, "redirect-gateway") || strings.Contains(loop, "duplicate-cn") || strings.Contains(loop, "reneg-sec 0") || strings.Contains(loop, "client-connect") {
		t.Fatal("a temporary listener pushes a default route")
	}
	if !strings.Contains(product, "\nserver 10.71.0.0 255.255.0.0\n") || !strings.Contains(product, "\nmax-clients 65534\n") {
		t.Fatal("the product listener is not sized for the /16 pool")
	}
	added, err := addInternetRoutes("dev apovpn0\nport 41194\nserver 10.71.0.0 255.255.0.0\nverb 3\n")
	if err != nil || !strings.Contains(added, internetLines()) {
		t.Fatal("the saved product listener was not extended")
	}
	again, err := addInternetRoutes(added)
	if err != nil || again != added {
		t.Fatal("the route push was repeated")
	}
	if _, err = addInternetRoutes("dev ovtnsrv0\nport 11941\nserver 10.77.20.0 255.255.255.0\n"); err == nil {
		t.Fatal("a temporary listener was changed")
	}
	if !trustConfig("/var/lib/apadana/openvpn", product) {
		t.Fatal("the default route blocked password updates")
	}
	if trustConfig("/tmp/ovpn", "redirect-gateway def1\nauth-user-pass-verify /tmp/ovpn/auth.sh via-file\n") {
		t.Fatal("a temporary redirect was accepted")
	}
}

func TestWriteServiceRequiresCertificateAndPassword(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, sm, cm := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	server, err := IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := OpenServer(key, sm, server)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClient(key, authority, am, cm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, cm, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)
	dir := t.TempDir()
	if err = WriteService(dir, leaf, []Login{{Name: cm.ResourceID, Password: password}}, loopbackSettings()); err != nil {
		t.Fatal("service was not written")
	}
	config, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil {
		t.Fatal("fixture")
	}
	text := string(config)
	for _, line := range []string{"verify-client-cert require\n", "remote-cert-tls client\n", "script-security 2\n", "auth-user-pass-verify ", " via-file\n", "local 127.0.0.1\n", "management ", "mgmt.sock unix\n"} {
		if !strings.Contains(text, line) {
			t.Fatal("service config does not require both factors")
		}
	}
	for _, line := range []string{"client-cert-not-required", "verify-client-cert none", "auth-user-pass-optional", "redirect-gateway"} {
		if strings.Contains(text, line) {
			t.Fatal("service config weakens authentication")
		}
	}
	script, err := os.ReadFile(filepath.Join(dir, "auth.sh"))
	if err != nil || !bytes.Contains(script, []byte(`ENVIRON["common_name"]`)) || !bytes.Contains(script, []byte("held")) || !bytes.Contains(script, []byte("f[1] == name || name == cn")) || !bytes.Contains(script, []byte(`ENVIRON["tls_serial_0"]`)) {
		t.Fatal("auth script does not bind the certificate name")
	}
	if bytes.Contains(config, password) || bytes.Contains(script, password) {
		t.Fatal("password stored in the service config")
	}
	stored, err := os.ReadFile(filepath.Join(dir, "passwords"))
	if err != nil || !bytes.Contains(stored, password) {
		t.Fatal("password file was not written")
	}
	if runtime.GOOS == "linux" {
		info, statErr := os.Stat(filepath.Join(dir, "passwords"))
		dirInfo, dirErr := os.Stat(dir)
		scriptInfo, scriptErr := os.Stat(filepath.Join(dir, "auth.sh"))
		if statErr != nil || dirErr != nil || scriptErr != nil || info.Mode().Perm() != 0600 || dirInfo.Mode().Perm() != 0700 || scriptInfo.Mode().Perm() != 0700 {
			t.Fatal("service files are not private")
		}
	}
	product := loopbackSettings()
	product.Device = "apdwg0"
	if err = WriteService(t.TempDir(), leaf, []Login{{Name: cm.ResourceID, Password: password}}, product); err == nil {
		t.Fatal("product interface was accepted")
	}
	if err = WriteService(t.TempDir(), leaf, []Login{{Name: cm.ResourceID, Password: []byte("abc")}}, loopbackSettings()); err == nil {
		t.Fatal("short password was accepted")
	}
	client, err := OpenCertificate(key, cm, issued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	if err = WriteService(t.TempDir(), Leaf{CA: client.CA, Cert: client.Client, Key: client.Key}, []Login{{Name: cm.ResourceID, Password: password}}, loopbackSettings()); err == nil {
		t.Fatal("client certificate was accepted as the server")
	}
	serial := client.Client.SerialNumber.String()
	serialDir := t.TempDir()
	if err = WriteService(serialDir, leaf, []Login{{Name: cm.ResourceID, Password: password, Serial: serial}}, loopbackSettings()); err != nil {
		t.Fatal("serial service was not written")
	}
	recorded, readErr := os.ReadFile(filepath.Join(serialDir, "serials"))
	if readErr != nil || string(recorded) != cm.ResourceID+" "+serial+"\n" {
		t.Fatal("current certificate serial was not recorded")
	}
	if err = WriteService(t.TempDir(), leaf, []Login{{Name: cm.ResourceID, Password: password, Serial: "12a"}}, loopbackSettings()); err == nil {
		t.Fatal("a non-decimal serial was accepted")
	}
}

func TestSetListenChangesOnlyTheAddress(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, sm, cm := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	server, err := IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := OpenServer(key, sm, server)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClient(key, authority, am, cm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, cm, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)
	dir := t.TempDir()
	if err = WriteService(dir, leaf, []Login{{Name: cm.ResourceID, Password: password}}, loopbackSettings()); err != nil {
		t.Fatal("service was not written")
	}
	before, err := os.ReadFile(filepath.Join(dir, "passwords"))
	if err != nil {
		t.Fatal("fixture")
	}
	next := loopbackSettings()
	next.Address = "0.0.0.0"
	next.Port = 11942
	if err = SetListen(dir, next); err != nil {
		t.Fatal("listen address was not changed")
	}
	config, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	after, readErr := os.ReadFile(filepath.Join(dir, "passwords"))
	if err != nil || readErr != nil || !bytes.Equal(before, after) || !bytes.Contains(config, []byte("local 0.0.0.0\nport 11942\n")) || !bytes.Contains(config, []byte("dev ovtnsrv0\n")) || bytes.Contains(config, password) {
		t.Fatal("listen change touched more than the address")
	}
	bad := next
	bad.Address = "127.0.0.1\nredirect-gateway def1"
	if SetListen(dir, bad) == nil {
		t.Fatal("a listen line was injected")
	}
}

func TestConnectionCapFileIsTheLoginDoor(t *testing.T) {
	dir := t.TempDir()
	name := sampleMaterial().ResourceID
	cap := int64(1)
	if err := writeConnectionCap(dir, name, &cap); err != nil {
		t.Fatal("the cap was not recorded")
	}
	body, err := os.ReadFile(filepath.Join(dir, "caps", name))
	if err != nil || string(body) != "1\n" {
		t.Fatal("the cap file was not the login ceiling")
	}
	if err = writeConnectionCap(dir, name, nil); err != nil {
		t.Fatal("an empty cap was not cleared")
	}
	if _, err = os.Lstat(filepath.Join(dir, "caps", name)); !os.IsNotExist(err) {
		t.Fatal("an empty cap still refused logins")
	}
	wide := int64(9)
	if err = writeConnectionCap(dir, name, &wide); err != nil {
		t.Fatal("a cap above 8 was rejected")
	}
	body, err = os.ReadFile(filepath.Join(dir, "caps", name))
	if err != nil || string(body) != "9\n" {
		t.Fatal("a cap above 8 was not the login ceiling")
	}
}

func TestHoldKeepsTheCredential(t *testing.T) {
	dir := t.TempDir()
	name := sampleMaterial().ResourceID
	if err := holdClient(dir, name); err != nil {
		t.Fatal("client was not held")
	}
	if err := holdClient(dir, name); err != nil {
		t.Fatal("holding the same client twice failed")
	}
	body, err := os.ReadFile(filepath.Join(dir, "held"))
	if err != nil || string(body) != name+"\n" {
		t.Fatal("hold file did not record the client")
	}
	if err = releaseClient(dir, name); err != nil {
		t.Fatal("client was not released")
	}
	body, err = os.ReadFile(filepath.Join(dir, "held"))
	if err != nil || len(bytes.TrimSpace(body)) != 0 {
		t.Fatal("release kept the client closed")
	}
	if holdClient(dir, "not-an-id") == nil {
		t.Fatal("an invalid client was held")
	}
}

func TestStaleAuthScriptIsReplaced(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "auth.sh")
	if err := os.WriteFile(stale, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal("fixture")
	}
	if err := installAuthScript(dir); err != nil {
		t.Fatal("the auth script was not replaced")
	}
	script, err := os.ReadFile(stale)
	if err != nil || !bytes.Contains(script, []byte("f[3] == cn")) || !bytes.Contains(script, []byte(`ENVIRON["common_name"]`)) || !bytes.Contains(script, []byte("held")) || bytes.Contains(script, []byte("status 2")) || bytes.Contains(script, []byte("#!/bin/sh\nexit 1\n")) || bytes.Contains(script, []byte("kill")) {
		t.Fatal("the auth script was not replaced")
	}
	door, err := os.ReadFile(filepath.Join(dir, "connect"))
	if err != nil || !bytes.Contains(door, []byte("/caps/")) || !bytes.Contains(door, []byte("ifconfig_pool_remote_ip")) || !bytes.Contains(door, []byte("/var/lib/apadana/ocserv/live/")) || !bytes.Contains(door, []byte("/var/lib/apadana/l2tp/live/")) || bytes.Contains(door, []byte("status 2")) || bytes.Contains(door, []byte("kill")) {
		t.Fatal("the connect script does not refuse an extra tunnel")
	}
	if runtime.GOOS == "linux" {
		info, statErr := os.Stat(stale)
		if statErr != nil || info.Mode().Perm() != 0o700 {
			t.Fatal("the auth script is not private")
		}
	}
	if err = installAuthScript(dir); err != nil {
		t.Fatal("the current auth script was not kept")
	}
	kept, err := os.ReadFile(stale)
	if err != nil || !bytes.Equal(script, kept) {
		t.Fatal("the current auth script was rewritten")
	}
}

func TestReplaceTrustKeepsTheServiceConfig(t *testing.T) {
	now := time.Date(2026, 11, 14, 15, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, sm, cm := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	leaf, password := issueServiceLeaf(t, key, am, sm, cm)
	defer clear(password)
	dir := t.TempDir()
	if ReplaceTrust(dir, leaf, []Login{{Name: cm.ResourceID, Password: password}}) == nil {
		t.Fatal("a missing service was replaced")
	}
	if err := WriteService(dir, leaf, []Login{{Name: cm.ResourceID, Password: password}}, loopbackSettings()); err != nil {
		t.Fatal("service was not written")
	}
	conf, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil {
		t.Fatal("fixture")
	}
	am2 := am
	am2.AuthorityID = "88888888-8888-4888-8888-888888888888"
	sm2 := sm
	sm2.AuthorityID = am2.AuthorityID
	sm2.ServerID = "99999999-9999-4999-8999-999999999999"
	second := extraClient(now)
	leaf2, password2 := issueServiceLeaf(t, key, am2, sm2, second)
	defer clear(password2)
	if err = ReplaceTrust(dir, leaf2, []Login{{Name: second.ResourceID, Password: password2}}); err != nil {
		t.Fatal("trust was not replaced")
	}
	after, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil || !bytes.Equal(conf, after) {
		t.Fatal("service config changed")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	want := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf2.CA.Raw})
	if err != nil || !bytes.Equal(ca, want) {
		t.Fatal("authority was not replaced")
	}
	body, err := os.ReadFile(filepath.Join(dir, "passwords"))
	if err != nil || !bytes.Contains(body, []byte(second.ResourceID+"\t")) || bytes.Contains(body, []byte(cm.ResourceID+"\t")) {
		clear(body)
		t.Fatal("password file did not follow the account")
	}
	clear(body)
	if err = ReplaceTrust(dir, leaf2, nil); err != nil {
		t.Fatal("empty account list was refused")
	}
	body, err = os.ReadFile(filepath.Join(dir, "passwords"))
	if err != nil || len(body) != 0 {
		t.Fatal("password file was not cleared")
	}
	after, err = os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil || !bytes.Equal(conf, after) {
		t.Fatal("service config changed")
	}
	if WriteService(dir, leaf2, nil, loopbackSettings()) == nil {
		t.Fatal("an existing service was rewritten")
	}
	if same, err := SameTrust(dir, leaf2, nil); err != nil || !same {
		t.Fatal("the cleared service did not match")
	}
	if same, err := SameTrust(dir, leaf2, []Login{{Name: second.ResourceID, Password: password2}}); err != nil || same {
		t.Fatal("an old password still matched")
	}
}

func issueServiceLeaf(t *testing.T, key [32]byte, am AuthorityMaterial, sm ServerMaterial, cm Material) (Leaf, []byte) {
	t.Helper()
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	server, err := IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := OpenServer(key, sm, server)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClient(key, authority, am, cm, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, cm, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	return leaf, password
}

func TestConnectScriptLocksInsideTheNodeDirectory(t *testing.T) {
	script := connectScript("/var/lib/apadana/openvpn")
	if !strings.Contains(script, "exec 8>/var/lib/apadana/local-node/session.lock\n") || strings.Contains(script, "/var/lib/apadana/session.lock") {
		t.Fatal("the connect lock is outside the writable node directory")
	}
	down := disconnectScript("/var/lib/apadana/openvpn")
	if !strings.Contains(down, "bytes_received") || !strings.Contains(down, "/var/lib/apadana/openvpn/final/") {
		t.Fatal("disconnect does not keep the final counters")
	}
}

func TestManagedServerDetectsSilentDisconnectInTenSeconds(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		body := DisplayConfig(41194, transport)
		for _, line := range []string{"\nping 3\n", "\nping-restart 10\n", "\npush \"ping 3\"\n", "\npush \"ping-restart 30\"\n"} {
			if !strings.Contains(body, line) {
				t.Fatalf("%s listener missing %q", transport, line)
			}
		}
		if strings.Contains(body, "\nkeepalive ") {
			t.Fatalf("%s listener still doubles the timeout via keepalive", transport)
		}
	}
}
