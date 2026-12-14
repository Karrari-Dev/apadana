//go:build linux

package ovpnservice

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/protocols/openvpn"
)

func TestPrepareInstalledOpenVPNDirectory(t *testing.T) {
	if os.Getenv("APADANA_OVPN_PREPARE") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("the private directory needs root")
	}
	if Directory != "/var/lib/apadana/openvpn" || !Owned(Directory) {
		t.Fatal("the product directory was rejected")
	}
	info, err := os.Stat(Directory)
	if err == nil && info.IsDir() {
		entries, readErr := os.ReadDir(Directory)
		if readErr != nil || len(entries) != 0 {
			t.Fatal("the product directory is already present")
		}
	} else if err != nil && !os.IsNotExist(err) {
		t.Fatal("the product directory was not readable")
	}
	now := time.Now().UTC()
	key := testKey(t)
	authorityMaterial := openvpn.AuthorityMaterial{KeyID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", NodeID: "22222222-2222-4222-8222-222222222222", AuthorityID: "55555555-5555-4555-8555-555555555555", Generation: 1, Revision: 1, Version: 1, Now: now}
	serverMaterial := openvpn.ServerMaterial{KeyID: authorityMaterial.KeyID, NodeID: authorityMaterial.NodeID, AuthorityID: authorityMaterial.AuthorityID, ServerID: "66666666-6666-4666-8666-666666666666", Generation: 1, Revision: 1, Version: 1, Now: now}
	authority, err := openvpn.IssueAuthority(key, authorityMaterial, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	sealed, err := openvpn.IssueServer(key, authority, authorityMaterial, serverMaterial, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf, err := openvpn.OpenServer(key, serverMaterial, sealed)
	if err != nil {
		t.Fatal("fixture")
	}
	settings := Listen()
	if err = openvpn.WriteService(Directory, leaf, nil, settings); err != nil {
		t.Fatal("the private directory was not prepared")
	}
	conf, err := os.Stat(Directory + "/server.conf")
	if err != nil || !conf.Mode().IsRegular() {
		t.Fatal("the private directory was not prepared")
	}
	t.Log("directory-prepared")
}

func TestRetargetInstalledOpenVPNListen(t *testing.T) {
	if os.Getenv("APADANA_OVPN_LISTEN") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("the product listener needs root")
	}
	passwords := Directory + "/passwords"
	before, err := os.Stat(passwords)
	if err != nil || !before.Mode().IsRegular() || before.Size() != 0 {
		t.Fatal("the product directory has an account password")
	}
	pidText, err := os.ReadFile(Directory + "/service.pid")
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(pidText)))
	commandLine, cmdErr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || convErr != nil || pid < 2 || cmdErr != nil || !bytes.Contains(commandLine, []byte("openvpn")) || !bytes.Contains(commandLine, []byte(Directory+"/server.conf")) {
		t.Fatal("refused an unrelated process")
	}
	if err = openvpn.SetListen(Directory, Listen()); err != nil {
		t.Fatal("the product listener was not moved")
	}
	after, err := os.Stat(passwords)
	config, readErr := os.ReadFile(Directory + "/server.conf")
	if err != nil || readErr != nil || after.Size() != 0 || !bytes.Contains(config, []byte("local 0.0.0.0\nport 41194\n")) {
		t.Fatal("the product listener change was not exact")
	}
	if err = syscall.Kill(pid, syscall.SIGHUP); err != nil {
		t.Fatal("the running listener did not reload")
	}
	deadline := time.Now().Add(8 * time.Second)
	open := false
	for time.Now().Before(deadline) {
		table, tableErr := os.ReadFile("/proc/net/udp")
		want := []byte(fmt.Sprintf("00000000:%04X", Listen().Port))
		loop := []byte(fmt.Sprintf("0100007F:%04X", Listen().Port))
		if tableErr == nil && bytes.Contains(bytes.ToUpper(table), want) && !bytes.Contains(bytes.ToUpper(table), loop) {
			open = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !open {
		t.Fatal("the product listener stayed inside the server")
	}
	if _, err = os.Stat("/sys/class/net/apdwg0"); err != nil {
		t.Fatal("wireguard disappeared")
	}
	t.Log("listener-open")
}
