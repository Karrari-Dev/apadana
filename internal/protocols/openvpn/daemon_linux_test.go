//go:build linux

package openvpn

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
)

const (
	testPool   = "10.77.20.0/24"
	serverDev  = "ovtnsrv0"
	goodDev    = "ovtncl0"
	badDev     = "ovtncl1"
	mixedDev   = "ovtncl2"
	foreignDev = "ovtncl3"
)

func TestDaemonAcceptsCertificateAndPassword(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn daemon test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = exec.LookPath("ip"); err != nil {
		t.Fatal("ip is not installed")
	}
	if _, err = os.Stat("/dev/net/tun"); err != nil {
		t.Fatal("tun device is missing")
	}
	_, pool, err := net.ParseCIDR(testPool)
	if err != nil || pool.Contains(net.ParseIP("10.66.10.1")) {
		t.Fatal("test pool overlaps wireguard")
	}
	for _, name := range []string{serverDev, goodDev, badDev, mixedDev, foreignDev} {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	beforeLinks := linkSet()
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", testPool))) != 0 {
		t.Fatal("test pool is already routed")
	}
	t.Cleanup(func() {
		for _, name := range []string{serverDev, goodDev, badDev, mixedDev, foreignDev} {
			deleteTestDevice(name)
		}
	})

	now := time.Now().UTC()
	key := testKey(t)
	am, sm := authorityMaterial(now), serverMaterial(now)
	first, second := clientMaterial(now), extraClient(now)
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
	clientA, err := IssueClient(key, authority, am, first, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	clientB, err := IssueClient(key, authority, am, second, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	certA, err := OpenCertificate(key, first, clientA.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	passA, err := OpenPassword(key, first, clientA.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(passA)
	passB, err := OpenPassword(key, second, clientB.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(passB)
	foreignIssued, err := Issue(key, clientMaterial(now), rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	foreignCert, err := OpenCertificate(key, clientMaterial(now), foreignIssued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	foreignPass, err := OpenPassword(key, clientMaterial(now), foreignIssued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(foreignPass)

	port := freeUDPPort(t)
	root := t.TempDir()
	serverDir := filepath.Join(root, "server")
	settings := loopbackSettings()
	settings.Port = port
	if err = WriteService(serverDir, leaf, []Login{{Name: first.ResourceID, Password: passA}, {Name: second.ResourceID, Password: passB}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	if text, readErr := os.ReadFile(filepath.Join(serverDir, "server.conf")); readErr != nil || !bytes.Contains(text, []byte("local 127.0.0.1\n")) || bytes.Contains(text, []byte("redirect-gateway")) {
		t.Fatal("daemon is not loopback")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		failLog(t, "daemon did not start", []string{filepath.Join(serverDir, "service.log")}, passA, passB, foreignPass)
	}
	defer server.Stop()
	note("server-ready")

	goodDir := filepath.Join(root, "good")
	if err = writeClient(goodDir, goodDev, port, 2, certA.CA.Raw, certA.Client.Raw, certA.Key, []byte(first.ResourceID), passA, false); err != nil {
		t.Fatal("fixture")
	}
	if !clientBecameReady(t, bin, goodDir, 15*time.Second, []string{filepath.Join(goodDir, "service.log"), filepath.Join(serverDir, "service.log")}, passA, passB, foreignPass) {
		failLog(t, "client with both factors did not start", []string{filepath.Join(goodDir, "service.log"), filepath.Join(serverDir, "service.log")}, passA, passB, foreignPass)
	}
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "ok")
	note("client-ready")
	assertRoute(t, beforeRoute, beforeWG)

	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	badDir := filepath.Join(root, "bad")
	wrong := append([]byte(nil), passA...)
	if wrong[0] == 'A' {
		wrong[0] = 'B'
	} else {
		wrong[0] = 'A'
	}
	defer clear(wrong)
	if err = writeClient(badDir, badDev, port, 1, certA.CA.Raw, certA.Client.Raw, certA.Key, []byte(first.ResourceID), wrong, false); err != nil {
		t.Fatal("fixture")
	}
	if clientBecameReady(t, bin, badDir, 12*time.Second, nil) {
		t.Fatal("client with the wrong password started")
	}
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "reject")
	note("bad-password-rejected")

	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	mixedDir := filepath.Join(root, "mixed")
	if err = writeClient(mixedDir, mixedDev, port, 1, certA.CA.Raw, certA.Client.Raw, certA.Key, []byte(second.ResourceID), passB, false); err != nil {
		t.Fatal("fixture")
	}
	if clientBecameReady(t, bin, mixedDir, 12*time.Second, nil) {
		t.Fatal("certificate and a different password started")
	}
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "cn-mismatch")
	note("mismatch-rejected")

	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	foreignDir := filepath.Join(root, "foreign")
	if err = writeClient(foreignDir, foreignDev, port, 1, foreignCert.CA.Raw, foreignCert.Client.Raw, foreignCert.Key, []byte(clientMaterial(now).ResourceID), foreignPass, false); err != nil {
		t.Fatal("fixture")
	}
	if clientBecameReady(t, bin, foreignDir, 12*time.Second, nil) {
		t.Fatal("certificate from another authority started")
	}
	if bytes.Equal(bytes.TrimSpace(readOrEmpty(filepath.Join(serverDir, "auth-result"))), []byte("ok")) {
		t.Fatal("certificate from another authority was admitted")
	}
	note("other-ca-rejected")

	server.Stop()
	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	after := linkSet()
	for name := range beforeLinks {
		if _, ok := after[name]; !ok {
			t.Fatal("a host interface disappeared")
		}
	}
	for name := range after {
		if strings.HasPrefix(name, "ovtn") {
			t.Fatal("test interface remained")
		}
	}
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", testPool))) != 0 {
		t.Fatal("test route remained")
	}
	for _, dir := range []string{serverDir, goodDir, badDir, mixedDir, foreignDir} {
		assertNoSecret(t, dir, passA)
		assertNoSecret(t, dir, passB)
		assertNoSecret(t, dir, foreignPass)
		assertNoSecret(t, dir, wrong)
	}
	for _, unit := range []string{"apadana-panel.service", "apadana-local-node.service", "apadana-network.service", "apadana-postgresql.service"} {
		out, activeErr := exec.Command("systemctl", "is-active", unit).Output()
		if activeErr != nil || strings.TrimSpace(string(out)) != "active" {
			t.Fatal("a panel unit is not active")
		}
	}
	note("stopped")
}

func TestDaemonCloseSessionEndsTheTunnel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn daemon test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = os.Stat("/dev/net/tun"); err != nil {
		t.Fatal("tun device is missing")
	}
	for _, name := range []string{serverDev, goodDev, badDev, mixedDev} {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	t.Cleanup(func() {
		for _, name := range []string{serverDev, goodDev, badDev, mixedDev} {
			deleteTestDevice(name)
		}
	})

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
	cert, err := OpenCertificate(key, client, issued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, client, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)

	root := t.TempDir()
	serverDir := filepath.Join(root, "server")
	settings := loopbackSettings()
	settings.Port = freeUDPPort(t)
	if err = WriteService(serverDir, leaf, []Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		failLog(t, "daemon did not start", []string{filepath.Join(serverDir, "service.log")}, password)
	}
	defer server.Stop()

	liveDir := filepath.Join(root, "live")
	if err = writeClient(liveDir, goodDev, settings.Port, 1, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, true); err != nil {
		t.Fatal("fixture")
	}
	live := launchReady(t, bin, liveDir, 15*time.Second, []string{filepath.Join(liveDir, "service.log"), filepath.Join(serverDir, "service.log")}, password)
	defer live.Stop()
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	note("session-open")
	if processGone(live) {
		t.Fatal("client exited before the session was closed")
	}
	final, err := server.CloseSession(client.ResourceID)
	if err != nil {
		t.Fatal("session was not closed")
	}
	waitSession(t, server, client.ResourceID, false, 8*time.Second)
	kept, err := server.RecordedUsage(client.ResourceID)
	if err != nil || kept != final || kept.Lifetime != client.ResourceID || kept.Sequence < 1 || kept.Terminal || kept.UploadBytes < 0 || kept.DownloadBytes < 0 {
		t.Fatal("final usage was not kept")
	}
	left := time.Now().Add(8 * time.Second)
	for time.Now().Before(left) && !sessionLeft(live.log) && !processGone(live) {
		time.Sleep(200 * time.Millisecond)
	}
	if !sessionLeft(live.log) && !processGone(live) {
		note("client-alive")
		failLog(t, "session stayed connected", []string{live.log, filepath.Join(serverDir, "service.log")}, password)
	}
	stored, err := os.ReadFile(filepath.Join(serverDir, "passwords"))
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	if err != nil || heldErr != nil || !bytes.Contains(stored, password) || string(held) != client.ResourceID+"\n" {
		t.Fatal("close removed the credential")
	}
	note("session-cut")
	live.Stop()

	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	heldDir := filepath.Join(root, "held")
	if err = writeClient(heldDir, badDev, settings.Port, 1, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, false); err != nil {
		t.Fatal("fixture")
	}
	if clientBecameReady(t, bin, heldDir, 12*time.Second, nil) {
		t.Fatal("closed client connected again")
	}
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "held")
	note("held-rejected")

	if err = server.ResumeSession(client.ResourceID); err != nil {
		t.Fatal("client was not released")
	}
	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	againDir := filepath.Join(root, "again")
	if err = writeClient(againDir, mixedDev, settings.Port, 2, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, false); err != nil {
		t.Fatal("fixture")
	}
	again := launchReady(t, bin, againDir, 15*time.Second, []string{filepath.Join(againDir, "service.log"), filepath.Join(serverDir, "service.log")}, password)
	defer again.Stop()
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "ok")
	note("resumed")
	again.Stop()
	server.Stop()

	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", testPool))) != 0 {
		t.Fatal("test route remained")
	}
	for _, dir := range []string{serverDir, liveDir, heldDir, againDir} {
		assertNoSecret(t, dir, password)
	}
	for _, unit := range []string{"apadana-panel.service", "apadana-local-node.service", "apadana-network.service", "apadana-postgresql.service"} {
		out, activeErr := exec.Command("systemctl", "is-active", unit).Output()
		if activeErr != nil || strings.TrimSpace(string(out)) != "active" {
			t.Fatal("a panel unit is not active")
		}
	}
}

func TestDaemonRecordsUsageBeforeClosing(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn daemon test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if bytes.Contains(commandBytes("ip", "netns", "list"), []byte("ovpnns0")) {
		t.Fatal("test namespace was already present")
	}
	for _, name := range []string{serverDev, goodDev, badDev} {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "delete", "ovpnns0").Run()
		for _, name := range []string{serverDev, goodDev, badDev} {
			deleteTestDevice(name)
		}
	})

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
	cert, err := OpenCertificate(key, client, issued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, client, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)

	root := t.TempDir()
	serverDir := filepath.Join(root, "server")
	settings := loopbackSettings()
	settings.Port = freeUDPPort(t)
	if err = WriteService(serverDir, leaf, []Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		failLog(t, "daemon did not start", []string{filepath.Join(serverDir, "service.log")}, password)
	}
	defer server.Stop()

	liveDir := filepath.Join(root, "live")
	if err = writeClient(liveDir, goodDev, settings.Port, 1, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, true); err != nil {
		t.Fatal("fixture")
	}
	live := launchReady(t, bin, liveDir, 15*time.Second, []string{filepath.Join(liveDir, "service.log"), filepath.Join(serverDir, "service.log")}, password)
	defer live.Stop()
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	note("usage-open")
	if processGone(live) {
		t.Fatal("client exited before usage was read")
	}
	isolateServerDevice(t)
	route, routeErr := exec.Command("ip", "route", "get", "10.77.20.1", "from", "10.77.20.2").Output()
	if routeErr != nil || !bytes.Contains(route, []byte("dev ovtncl0")) || bytes.Contains(route, []byte("dev ovtnsrv0")) {
		t.Fatal("traffic would not cross the tunnel")
	}
	if processGone(live) {
		t.Fatal("client exited when the tunnel moved")
	}
	stopSink := startUsageSink(t)
	defer stopSink()

	before, err := server.SessionUsage(client.ResourceID)
	if err != nil {
		t.Fatal("live usage was not read")
	}
	sendUpload(t)
	deadline := time.Now().Add(5 * time.Second)
	var after Traffic
	for {
		after, err = server.SessionUsage(client.ResourceID)
		if err != nil {
			t.Fatal("live usage was not read")
		}
		if after.UploadBytes < before.UploadBytes || after.DownloadBytes < before.DownloadBytes {
			t.Fatal("usage decreased")
		}
		upload := after.UploadBytes - before.UploadBytes
		download := after.DownloadBytes - before.DownloadBytes
		if upload >= 25000 && upload > download {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("usage direction was wrong")
		}
		time.Sleep(200 * time.Millisecond)
	}
	note("usage-direction")

	final, err := server.CloseSession(client.ResourceID)
	if err != nil || final.Terminal || final.Lifetime != client.ResourceID || final.Sequence < 1 || final.UploadBytes < after.UploadBytes || final.DownloadBytes < after.DownloadBytes {
		t.Fatal("final usage was not recorded")
	}
	waitSession(t, server, client.ResourceID, false, 8*time.Second)
	kept, err := server.RecordedUsage(client.ResourceID)
	if err != nil || kept != final {
		t.Fatal("final usage was not kept")
	}
	info, err := os.Stat(filepath.Join(serverDir, "usage"))
	stored, readErr := os.ReadFile(filepath.Join(serverDir, "passwords"))
	usageBody, usageErr := os.ReadFile(filepath.Join(serverDir, "usage"))
	if err != nil || readErr != nil || usageErr != nil || info.Mode().Perm() != 0600 || !bytes.Contains(stored, password) || bytes.Contains(usageBody, password) {
		t.Fatal("usage record changed the credential")
	}
	note("usage-kept")
	live.Stop()

	if err = server.ResumeSession(client.ResourceID); err != nil {
		t.Fatal("client was not released")
	}
	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	againDir := filepath.Join(root, "again")
	if err = writeClient(againDir, badDev, settings.Port, 2, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, false); err != nil {
		t.Fatal("fixture")
	}
	again := launchReady(t, bin, againDir, 15*time.Second, []string{filepath.Join(againDir, "service.log"), filepath.Join(serverDir, "service.log")}, password)
	defer again.Stop()
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "ok")
	next, err := server.CloseSession(client.ResourceID)
	if err != nil || next.Terminal {
		t.Fatal("later usage was not recorded")
	}
	result, err := accounting.Advance(&final, next)
	if err != nil || result.Stale || result.Credit.UploadBytes < 0 || result.Credit.DownloadBytes < 0 || next.UploadBytes < final.UploadBytes || next.DownloadBytes < final.DownloadBytes {
		t.Fatal("later usage went backwards")
	}
	note("usage-resumed")
	stopSink()
	again.Stop()
	server.Stop()
	_ = exec.Command("ip", "netns", "delete", "ovpnns0").Run()

	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", testPool))) != 0 {
		t.Fatal("test route remained")
	}
	if bytes.Contains(commandBytes("ip", "netns", "list"), []byte("ovpnns0")) {
		t.Fatal("test namespace remained")
	}
	for _, unit := range []string{"apadana-panel.service", "apadana-local-node.service", "apadana-network.service", "apadana-postgresql.service"} {
		out, activeErr := exec.Command("systemctl", "is-active", unit).Output()
		if activeErr != nil || strings.TrimSpace(string(out)) != "active" {
			t.Fatal("a panel unit is not active")
		}
	}
}

func TestDaemonLimitClosesTheSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn daemon test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if bytes.Contains(commandBytes("ip", "netns", "list"), []byte("ovpnns0")) {
		t.Fatal("test namespace was already present")
	}
	for _, name := range []string{serverDev, goodDev, badDev, mixedDev} {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "delete", "ovpnns0").Run()
		for _, name := range []string{serverDev, goodDev, badDev, mixedDev} {
			deleteTestDevice(name)
		}
	})

	nowTime := time.Now().UTC()
	key := testKey(t)
	am, sm, client := authorityMaterial(nowTime), serverMaterial(nowTime), clientMaterial(nowTime)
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
	cert, err := OpenCertificate(key, client, issued.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	password, err := OpenPassword(key, client, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password)

	root := t.TempDir()
	serverDir := filepath.Join(root, "server")
	settings := loopbackSettings()
	settings.Port = freeUDPPort(t)
	if err = WriteService(serverDir, leaf, []Login{{Name: client.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		failLog(t, "daemon did not start", []string{filepath.Join(serverDir, "service.log")}, password)
	}
	defer server.Stop()
	liveDir := filepath.Join(root, "live")
	if err = writeClient(liveDir, goodDev, settings.Port, 1, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, true); err != nil {
		t.Fatal("fixture")
	}
	live := launchReady(t, bin, liveDir, 15*time.Second, []string{filepath.Join(liveDir, "service.log"), filepath.Join(serverDir, "service.log")}, password)
	defer live.Stop()
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	one := int64(1)
	if _, closed, err := server.EnforceLimit(client.ResourceID, Limit{Volume: &one, Now: time.Now().Unix(), CutoffUpload: &one}); err == nil || closed {
		t.Fatal("a partial usage fence closed the session")
	}
	if open, err := server.SessionOpen(client.ResourceID); err != nil || !open {
		t.Fatal("a rejected limit ended the session")
	}
	if _, closed, err := server.EnforceLimit(client.ResourceID, Limit{Now: time.Now().Unix()}); err != nil || closed {
		t.Fatal("an open account was closed")
	}
	note("limit-open")

	isolateServerDevice(t)
	stopSink := startUsageSink(t)
	defer stopSink()
	sendUpload(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		usage, usageErr := server.SessionUsage(client.ResourceID)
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
	final, closed, err := server.EnforceLimit(client.ResourceID, Limit{Volume: &volume, Now: time.Now().Unix()})
	if err != nil || !closed || final.Terminal || final.Sequence < 1 || final.UploadBytes < 1000 || final.DownloadBytes < 0 {
		t.Fatal("volume did not record and close the session")
	}
	waitSession(t, server, client.ResourceID, false, 8*time.Second)
	kept, err := server.RecordedUsage(client.ResourceID)
	held, heldErr := os.ReadFile(filepath.Join(serverDir, "held"))
	stored, readErr := os.ReadFile(filepath.Join(serverDir, "passwords"))
	if err != nil || heldErr != nil || readErr != nil || kept != final || string(held) != client.ResourceID+"\n" || !bytes.Contains(stored, password) {
		t.Fatal("volume close removed the credential or the sample")
	}
	note("limit-volume")
	if _, stillClosed, err := server.EnforceLimit(client.ResourceID, Limit{Volume: &volume, Now: time.Now().Unix()}); err != nil || !stillClosed {
		t.Fatal("a closed account was released")
	}
	live.Stop()
	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	heldDir := filepath.Join(root, "held")
	if err = writeClient(heldDir, badDev, settings.Port, 1, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, false); err != nil {
		t.Fatal("fixture")
	}
	if clientBecameReady(t, bin, heldDir, 12*time.Second, nil) {
		t.Fatal("closed client connected again")
	}
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "held")
	note("limit-held")

	if _, closed, err = server.EnforceLimit(client.ResourceID, Limit{Now: time.Now().Unix()}); err != nil || closed {
		t.Fatal("renewal did not release the client")
	}
	_ = os.Remove(filepath.Join(serverDir, "auth-result"))
	againDir := filepath.Join(root, "again")
	if err = writeClient(againDir, mixedDev, settings.Port, 2, cert.CA.Raw, cert.Client.Raw, cert.Key, []byte(client.ResourceID), password, true); err != nil {
		t.Fatal("fixture")
	}
	again := launchReady(t, bin, againDir, 15*time.Second, []string{filepath.Join(againDir, "service.log"), filepath.Join(serverDir, "service.log")}, password)
	defer again.Stop()
	waitSession(t, server, client.ResourceID, true, 8*time.Second)
	expectAuth(t, filepath.Join(serverDir, "auth-result"), "ok")
	note("limit-renewed")
	now := time.Now().Unix()
	expired, closed, err := server.EnforceLimit(client.ResourceID, Limit{Now: now, Deadline: now})
	if err != nil || !closed || expired.UploadBytes < final.UploadBytes || expired.DownloadBytes < final.DownloadBytes {
		t.Fatal("expiry did not close the session")
	}
	waitSession(t, server, client.ResourceID, false, 8*time.Second)
	if advanced, err := accounting.Advance(&final, expired); err != nil || advanced.Stale || advanced.Credit.UploadBytes < 0 || advanced.Credit.DownloadBytes < 0 {
		t.Fatal("expiry usage went backwards")
	}
	note("limit-expiry")
	stopSink()
	again.Stop()
	server.Stop()
	_ = exec.Command("ip", "netns", "delete", "ovpnns0").Run()
	assertRoute(t, beforeRoute, beforeWG)
	if !deviceUp("apdwg0") || len(bytes.TrimSpace(commandBytes("ip", "route", "show", testPool))) != 0 || bytes.Contains(commandBytes("ip", "netns", "list"), []byte("ovpnns0")) {
		t.Fatal("the test left a route or namespace")
	}
	for _, unit := range []string{"apadana-panel.service", "apadana-local-node.service", "apadana-network.service", "apadana-postgresql.service"} {
		out, activeErr := exec.Command("systemctl", "is-active", unit).Output()
		if activeErr != nil || strings.TrimSpace(string(out)) != "active" {
			t.Fatal("a panel unit is not active")
		}
	}
}

func launchReady(t *testing.T, bin, dir string, wait time.Duration, logs []string, secrets ...[]byte) *Running {
	t.Helper()
	running, err := begin(bin, dir, "client.conf")
	if err != nil {
		failLog(t, "client did not launch", logs, secrets...)
		return nil
	}
	if running.WaitReady(wait) != nil {
		running.Stop()
		failLog(t, "client did not start", logs, secrets...)
		return nil
	}
	return running
}

func waitSession(t *testing.T, server *Running, name string, want bool, wait time.Duration) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		open, err := server.SessionOpen(name)
		if err != nil {
			note("session unknown")
			t.Fatal("session state unknown")
		}
		if open == want {
			return
		}
		if time.Now().After(deadline) {
			if want {
				t.Fatal("admitted client had no session")
			}
			t.Fatal("session stayed up")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func sessionLeft(path string) bool {
	body, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, marker := range []string{"SIGTERM", "SIGUSR1", "Connection reset", "process exiting", "process restarting", "AUTH_FAILED"} {
		if bytes.Contains(body, []byte(marker)) {
			return true
		}
	}
	return false
}

func processGone(running *Running) bool {
	select {
	case <-running.exited:
		return true
	default:
		return false
	}
}

func clientBecameReady(t *testing.T, bin, dir string, wait time.Duration, logs []string, secrets ...[]byte) bool {
	t.Helper()
	running, err := begin(bin, dir, "client.conf")
	if err != nil {
		failLog(t, "client did not launch", logs, secrets...)
		return false
	}
	defer running.Stop()
	return running.WaitReady(wait) == nil
}

func writeClient(dir, device string, port, retries int, caDER, certDER []byte, key *ecdsa.PrivateKey, user, password []byte, exitOnReset bool) error {
	if port < 1 || port > 65535 || retries < 1 || !strings.HasPrefix(device, "ovtn") || !validDevice(device) {
		return ErrInvalid
	}
	if err := os.MkdirAll(dir, 0700); err != nil || os.Chmod(dir, 0700) != nil {
		return ErrInvalid
	}
	abs, err := filepath.Abs(dir)
	if err != nil || !safePath(abs) {
		return ErrInvalid
	}
	if err = writePrivate(filepath.Join(abs, "ca.crt"), pemCertificate(caDER), 0600); err != nil {
		return err
	}
	if err = writePrivate(filepath.Join(abs, "client.crt"), pemCertificate(certDER), 0600); err != nil {
		return err
	}
	keyBody, err := pemKey(key)
	if err != nil {
		return err
	}
	defer clear(keyBody)
	if err = writePrivate(filepath.Join(abs, "client.key"), keyBody, 0600); err != nil {
		return err
	}
	auth := append(append(append([]byte{}, user...), '\n'), password...)
	auth = append(auth, '\n')
	defer clear(auth)
	if err = writePrivate(filepath.Join(abs, "auth.txt"), auth, 0600); err != nil {
		return err
	}
	config := fmt.Sprintf("client\nproto udp\ndev %s\ndev-type tun\nremote 127.0.0.1 %d\nnobind\nca %s\ncert %s\nkey %s\nauth-user-pass %s\nremote-cert-tls server\nroute-nopull\npull-filter ignore redirect-gateway\ndata-ciphers AES-256-GCM\ntls-version-min 1.2\nhand-window 8\nconnect-retry 1\nconnect-retry-max %d\nexplicit-exit-notify 1\nverb 3\n",
		device, port, filepath.Join(abs, "ca.crt"), filepath.Join(abs, "client.crt"), filepath.Join(abs, "client.key"), filepath.Join(abs, "auth.txt"), retries)
	if exitOnReset {
		config += "remap-usr1 SIGTERM\npull-filter ignore ping\npull-filter ignore ping-restart\nping 1\nping-exit 4\n"
	}
	if strings.Contains(config, string(password)) || !strings.Contains(config, "route-nopull\n") || strings.Contains(config, "redirect-gateway def1") {
		return ErrInvalid
	}
	return writePrivate(filepath.Join(abs, "client.conf"), []byte(config), 0600)
}

func pemCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestListenerBindsEveryInterface(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn listen test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = os.Stat("/dev/net/tun"); err != nil {
		t.Fatal("tun device is missing")
	}
	const device = "ovtnall0"
	if linkExists(device) {
		t.Fatal("test device was already present")
	}
	t.Cleanup(func() { deleteTestDevice(device) })
	now := time.Now().UTC()
	key := testKey(t)
	am, sm := authorityMaterial(now), serverMaterial(now)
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
	port := freeUDPPort(t)
	dir := t.TempDir()
	settings := Settings{Address: "127.0.0.1", Port: port, Device: device, Network: "10.77.24.0", Mask: "255.255.255.0"}
	if err = WriteService(dir, leaf, nil, settings); err != nil {
		t.Fatal("service was not written")
	}
	info, err := os.Stat(filepath.Join(dir, "passwords"))
	if err != nil || info.Size() != 0 {
		t.Fatal("a password was stored")
	}
	server, err := Start(bin, dir)
	if err != nil {
		t.Fatal("listener did not start")
	}
	defer server.Stop()
	if !udpPortOpen(port, "0100007F") {
		t.Fatal("listener did not start inside the server")
	}
	settings.Address = "0.0.0.0"
	if err = SetListen(dir, settings); err != nil || server.cmd == nil || server.cmd.Process == nil {
		t.Fatal("listen address was not changed")
	}
	if err = syscall.Kill(server.cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatal("the listener did not reload")
	}
	deadline := time.Now().Add(8 * time.Second)
	open := false
	for time.Now().Before(deadline) {
		select {
		case <-server.exited:
			t.Fatal("reload stopped the listener")
		default:
		}
		if udpPortOpen(port, "00000000") && !udpPortOpen(port, "0100007F") {
			open = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !open {
		t.Fatal("listener stayed inside the server")
	}
	if conn, listenErr := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port)); listenErr == nil {
		_ = conn.Close()
		t.Fatal("loopback could take the real port")
	}
}

func udpPortOpen(port int, address string) bool {
	body, err := os.ReadFile("/proc/net/udp")
	if err != nil || port < 1 || port > 65535 || len(address) != 8 {
		return false
	}
	return strings.Contains(strings.ToUpper(string(body)), address+fmt.Sprintf(":%04X", port))
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("fixture")
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.Port == 0 {
		t.Fatal("fixture")
	}
	return addr.Port
}

func linkExists(name string) bool {
	return exec.Command("ip", "link", "show", "dev", name).Run() == nil
}

func deviceUp(name string) bool {
	out, err := exec.Command("ip", "-o", "link", "show", "dev", name).Output()
	return err == nil && (bytes.Contains(out, []byte(",UP")) || bytes.Contains(out, []byte("<UP")))
}

func linkSet() map[string]struct{} {
	set := map[string]struct{}{}
	for _, line := range strings.Split(string(commandBytes("ip", "-o", "link", "show")), "\n") {
		fields := strings.SplitN(line, ": ", 3)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSpace(fields[1])
		if i := strings.IndexByte(name, '@'); i >= 0 {
			name = name[:i]
		}
		if name != "" {
			set[name] = struct{}{}
		}
	}
	return set
}

func commandBytes(name string, args ...string) []byte {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return nil
	}
	return out
}

func deleteTestDevice(name string) {
	if !strings.HasPrefix(name, "ovtn") || !validDevice(name) {
		return
	}
	_ = exec.Command("ip", "link", "delete", "dev", name).Run()
}

func assertRoute(t *testing.T, def, wg []byte) {
	t.Helper()
	if !bytes.Equal(commandBytes("ip", "route", "show", "default"), def) || !bytes.Equal(commandBytes("ip", "route", "show", "dev", "apdwg0"), wg) {
		t.Fatal("host route changed")
	}
}

func assertNoSecret(t *testing.T, dir string, secret []byte) {
	t.Helper()
	if len(secret) == 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal("fixture")
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "passwords" || entry.Name() == "auth.txt" {
			continue
		}
		body, readErr := os.ReadFile(filepath.Join(dir, entry.Name()))
		if readErr != nil || bytes.Contains(body, secret) {
			t.Fatal("password stored outside the password file")
		}
	}
}

func expectAuth(t *testing.T, path, want string) {
	t.Helper()
	reason := string(bytes.TrimSpace(readOrEmpty(path)))
	if reason == want {
		return
	}
	switch reason {
	case "", "ok", "reject", "cn-mismatch", "no-cn", "held":
		note("auth " + reason)
	}
	t.Fatal("authentication result was unexpected")
}

func readOrEmpty(path string) []byte {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return body
}

func note(msg string) {
	path := os.Getenv("APADANA_OVPN_STATUS")
	if path == "" || strings.ContainsAny(msg, "\r\n") || len(msg) > 80 {
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintln(file, msg)
	_ = file.Close()
}

func failLog(t *testing.T, msg string, logs []string, secrets ...[]byte) {
	t.Helper()
	for _, path := range logs {
		for _, line := range notable(path, secrets...) {
			note("log " + line)
		}
	}
	t.Fatal(msg)
}

func notable(path string, secrets ...[]byte) []string {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if len(body) > 1<<20 {
		body = body[:1<<20]
	}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		drop := false
		for _, secret := range secrets {
			if len(secret) > 0 && strings.Contains(line, string(secret)) {
				drop = true
			}
		}
		if drop || len(line) == 0 || len(line) > 180 {
			continue
		}
		if !strings.Contains(line, "ERROR") && !strings.Contains(line, "Options error") && !strings.Contains(line, "AUTH_FAILED") && !strings.Contains(line, "Cannot") && !strings.Contains(line, "TLS Error") && !strings.Contains(line, "Unrecognized") && !strings.Contains(line, "Exiting") {
			continue
		}
		line = uuidRE.ReplaceAllString(line, "id")
		line = ipRE.ReplaceAllString(line, "ip")
		out = append(out, line)
		if len(out) == 12 {
			break
		}
	}
	return out
}

var uuidRE = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
var ipRE = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)

func TestSessionsListsEachDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn daemon test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	if _, err = exec.LookPath("ip"); err != nil {
		t.Fatal("ip is not installed")
	}
	if _, err = os.Stat("/dev/net/tun"); err != nil {
		t.Fatal("tun device is missing")
	}
	const pool = "10.77.21.0/24"
	_, network, err := net.ParseCIDR(pool)
	if err != nil || network.Contains(net.ParseIP("10.66.10.1")) || network.Contains(net.ParseIP("10.77.20.1")) || network.Contains(net.ParseIP("10.77.30.1")) || network.Contains(net.ParseIP("10.77.33.1")) {
		t.Fatal("test pool overlaps")
	}
	devices := []string{"ovtnses0", "ovtnses1", "ovtnses2"}
	for _, name := range devices {
		if linkExists(name) {
			t.Fatal("test device was already present")
		}
	}
	if len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
		t.Fatal("test pool is already routed")
	}
	if !deviceUp("apdwg0") {
		t.Fatal("wireguard interface is down")
	}
	beforeRoute := commandBytes("ip", "route", "show", "default")
	beforeWG := commandBytes("ip", "route", "show", "dev", "apdwg0")
	beforePass := installedPasswordSize()
	t.Cleanup(func() {
		for _, name := range devices {
			deleteTestDevice(name)
		}
	})
	defer func() {
		assertRoute(t, beforeRoute, beforeWG)
		if !deviceUp("apdwg0") {
			t.Error("wireguard interface is down")
		}
		if len(bytes.TrimSpace(commandBytes("ip", "route", "show", pool))) != 0 {
			t.Error("test pool remained")
		}
		for _, name := range devices {
			if linkExists(name) {
				t.Error("test interface remained")
			}
		}
		if installedPasswordSize() != beforePass || beforePass > 0 {
			t.Error("installed password file changed")
		}
	}()

	now := time.Now().UTC()
	key := testKey(t)
	am, sm := authorityMaterial(now), serverMaterial(now)
	first, second := clientMaterial(now), extraClient(now)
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
	issuedA, err := IssueClient(key, authority, am, first, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	issuedB, err := IssueClient(key, authority, am, second, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	certA, err := OpenCertificate(key, first, issuedA.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	certB, err := OpenCertificate(key, second, issuedB.Certificate)
	if err != nil {
		t.Fatal("fixture")
	}
	passA, err := OpenPassword(key, first, issuedA.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(passA)
	passB, err := OpenPassword(key, second, issuedB.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(passB)

	port := freeUDPPort(t)
	if port == 41194 {
		t.Fatal("fixture")
	}
	root := t.TempDir()
	if strings.Contains(filepath.Clean(root), filepath.Clean("/var/lib/apadana/openvpn")) {
		t.Fatal("refused the installed directory")
	}
	serverDir := filepath.Join(root, "server")
	settings := loopbackSettings()
	settings.Port = port
	settings.Device = "ovtnses0"
	settings.Network = "10.77.21.0"
	if err = WriteService(serverDir, leaf, []Login{{Name: first.ResourceID, Password: passA}, {Name: second.ResourceID, Password: passB}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	server, err := Start(bin, serverDir)
	if err != nil {
		failLog(t, "daemon did not start", []string{filepath.Join(serverDir, "service.log")}, passA, passB)
	}
	defer server.Stop()

	waitRows := func(want int) []LiveSession {
		t.Helper()
		got := -1
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			rows, readErr := server.Sessions()
			if readErr == nil {
				got = len(rows)
				if got == want {
					return rows
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("session list %d", got)
		return nil
	}
	dirA := filepath.Join(root, "device-a")
	if err = writeClient(dirA, "ovtnses1", port, 2, certA.CA.Raw, certA.Client.Raw, certA.Key, []byte(first.ResourceID), passA, false); err != nil {
		t.Fatal("fixture")
	}
	clientA, err := begin(bin, dirA, "client.conf")
	if err != nil {
		t.Fatal("first device did not launch")
	}
	defer clientA.Stop()
	if clientA.WaitReady(15*time.Second) != nil {
		failLog(t, "first device did not connect", []string{filepath.Join(dirA, "service.log"), filepath.Join(serverDir, "service.log")}, passA, passB)
	}
	one := waitRows(1)
	if len(one) != 1 || one[0].Name != first.ResourceID || one[0].ClientID == "" || one[0].RealHost != "127.0.0.1" || one[0].Connected < 1 || one[0].Upload < 0 || one[0].Download < 0 {
		t.Fatal("first device")
	}
	note("session-one")

	dirB := filepath.Join(root, "device-b")
	if err = writeClient(dirB, "ovtnses2", port, 2, certB.CA.Raw, certB.Client.Raw, certB.Key, []byte(second.ResourceID), passB, false); err != nil {
		t.Fatal("fixture")
	}
	clientB, err := begin(bin, dirB, "client.conf")
	if err != nil {
		t.Fatal("second device did not launch")
	}
	defer clientB.Stop()
	if clientB.WaitReady(15*time.Second) != nil {
		failLog(t, "second device did not connect", []string{filepath.Join(dirB, "service.log"), filepath.Join(serverDir, "service.log")}, passA, passB)
	}
	two := waitRows(2)
	seen := map[string]string{}
	for _, row := range two {
		if row.RealHost != "127.0.0.1" || row.Connected < 1 || row.Upload < 0 || row.Download < 0 || seen[row.ClientID] != "" {
			t.Fatal("device row")
		}
		seen[row.ClientID] = row.Name
	}
	if len(seen) != 2 || !sessionName(seen, first.ResourceID) || !sessionName(seen, second.ResourceID) {
		t.Fatal("two devices")
	}
	note("session-two")
}

func sessionName(rows map[string]string, name string) bool {
	for _, value := range rows {
		if value == name {
			return true
		}
	}
	return false
}

func installedPasswordSize() int64 {
	info, err := os.Stat("/var/lib/apadana/openvpn/passwords")
	if err != nil {
		return -1
	}
	return info.Size()
}

func TestMain(m *testing.M) {
	for _, arg := range os.Args {
		if arg == "--apd-ovpn-sink" {
			os.Exit(sinkOpenVPN())
		}
		if arg == "--apd-ovpn-speed-send" {
			os.Exit(sendSpeedProbe())
		}
		if arg == "--apd-ovpn-speed-recv" {
			os.Exit(receiveUploadPackets())
		}
	}
	os.Exit(m.Run())
}

func sinkOpenVPN() int {
	target := "10.77.20.1:19077"
	switch os.Getenv("APADANA_OVPN_SINK") {
	case "":
	case "10.77.33.1:19077":
		target = "10.77.33.1:19077"
	default:
		return 2
	}
	addr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return 2
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return 3
	}
	defer conn.Close()
	if _, err = os.Stdout.WriteString("ready\n"); err != nil {
		return 4
	}
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	buf := make([]byte, 2048)
	reply := bytes.Repeat([]byte{2}, 32)
	for {
		_, from, readErr := conn.ReadFromUDP(buf)
		if readErr != nil {
			return 0
		}
		_, _ = conn.WriteToUDP(reply, from)
	}
}

func isolateServerDevice(t *testing.T) {
	t.Helper()
	if exec.Command("ip", "netns", "add", "ovpnns0").Run() != nil {
		t.Fatal("test namespace was not created")
	}
	if exec.Command("ip", "link", "set", serverDev, "netns", "ovpnns0").Run() != nil {
		t.Fatal("server tunnel was not isolated")
	}
	if exec.Command("ip", "netns", "exec", "ovpnns0", "ip", "link", "set", serverDev, "up").Run() != nil {
		t.Fatal("server tunnel did not come up")
	}
	if exec.Command("ip", "netns", "exec", "ovpnns0", "ip", "addr", "replace", "10.77.20.1/24", "dev", serverDev).Run() != nil {
		t.Fatal("server tunnel has no address")
	}
}

func startUsageSink(t *testing.T) func() {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command("ip", "netns", "exec", "ovpnns0", exe, "-test.run=^$", "--", "--apd-ovpn-sink")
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

func sendUpload(t *testing.T) {
	t.Helper()
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("10.77.20.2")}, &net.UDPAddr{IP: net.ParseIP("10.77.20.1"), Port: 19077})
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

func TestInstalledOpenVPNTrustsTheSealedAccount(t *testing.T) {
	if os.Getenv("APADANA_OVPN_TRUST") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("installed trust proof needs root")
	}
	dir := "/var/lib/apadana/openvpn"
	names := []string{"ca.crt", "server.crt", "server.key", "passwords", "server.conf"}
	before := map[string][]byte{}
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || (name != "passwords" && len(body) == 0) {
			t.Fatal("installed service is incomplete")
		}
		before[name] = body
	}
	if len(before["passwords"]) != 0 || !bytes.Contains(before["server.conf"], []byte("port 41194\n")) || !bytes.Contains(before["server.conf"], []byte("dev apovpn0\n")) {
		t.Fatal("installed listener is not the product service")
	}
	authPath := filepath.Join(dir, "auth-result")
	authBefore, authErr := os.ReadFile(authPath)
	hadAuth := authErr == nil
	pid := productPID(t, dir)
	defRoute := commandBytes("ip", "route", "show", "default")
	wgRoute := commandBytes("ip", "route", "show", "dev", "apdwg0")
	if !deviceUp("apdwg0") || len(defRoute) == 0 {
		t.Fatal("host network is not the product network")
	}
	units := []string{"apadana-panel.service", "apadana-postgresql.service", "apadana-local-node.service", "apadana-network.service"}
	stamps := map[string][]byte{}
	for _, unit := range units {
		stamp := bytes.TrimSpace(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", unit))
		if len(stamp) == 0 {
			t.Fatal("unit stamp missing")
		}
		stamps[unit] = append([]byte(nil), stamp...)
	}
	links := linkSet()
	restored := false
	recovered := false
	bringBack := func() {
		if productAlive(pid) {
			_ = ReloadService(dir)
			return
		}
		if recovered {
			return
		}
		recovered = true
		recoverProduct(dir)
	}
	restore := func() {
		if restored {
			return
		}
		restored = true
		for _, name := range []string{"ca.crt", "server.crt", "server.key", "passwords"} {
			_ = replacePrivate(filepath.Join(dir, name), before[name], 0600)
		}
		conf := filepath.Join(dir, "server.conf")
		if body, err := os.ReadFile(conf); err != nil || !bytes.Equal(body, before["server.conf"]) {
			_ = replacePrivate(conf, before["server.conf"], 0600)
		}
		if hadAuth {
			_ = replacePrivate(authPath, authBefore, 0600)
		} else {
			_ = os.Remove(authPath)
		}
		bringBack()
		deleteTestDevice("ovtntru0")
		deleteTestDevice("ovtntru1")
	}
	t.Cleanup(func() {
		restore()
		if !productAlive(pid) {
			bringBack()
		}
		if !waitProductUDP(8 * time.Second) {
			t.Errorf("listener did not return")
		}
		if body, err := os.ReadFile(filepath.Join(dir, "passwords")); err != nil || len(body) != 0 {
			t.Errorf("password file was not restored")
		}
		if body, err := os.ReadFile(filepath.Join(dir, "server.conf")); err != nil || !bytes.Equal(body, before["server.conf"]) {
			t.Errorf("listener config changed")
		}
		if !bytes.Equal(commandBytes("ip", "route", "show", "default"), defRoute) || !bytes.Equal(commandBytes("ip", "route", "show", "dev", "apdwg0"), wgRoute) || !deviceUp("apdwg0") {
			t.Errorf("host network changed")
		}
		for _, unit := range units {
			if !bytes.Equal(bytes.TrimSpace(commandBytes("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", unit)), stamps[unit]) {
				t.Errorf("a unit restarted")
			}
		}
		for name := range linkSet() {
			if _, ok := links[name]; !ok {
				t.Errorf("a test device remained")
			}
		}
		for _, body := range before {
			clear(body)
		}
		clear(authBefore)
	})

	now := time.Date(2026, 11, 14, 15, 30, 0, 0, time.UTC)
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
	if err = ReplaceTrust(dir, leaf, []Login{{Name: cm.ResourceID, Password: password}}); err != nil {
		t.Fatal("trust was not replaced")
	}
	if body, readErr := os.ReadFile(filepath.Join(dir, "server.conf")); readErr != nil || !bytes.Equal(body, before["server.conf"]) {
		t.Fatal("listener config changed")
	}
	assertRegularSecret(t, dir, password)
	reloads := openVPNInits(dir)
	if err = ReloadService(dir); err != nil || !waitReinitialized(dir, reloads, 8*time.Second) || !productAlive(pid) {
		if openVPNInits(dir) <= reloads {
			note("reload waiting")
		}
		note("reload " + classifyOpenVPNLog(filepath.Join(dir, "service.log")))
		t.Fatal("service did not reload")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	fileKey := key
	profile, err := ClientFile(fileKey, cm, issued.Certificate, issued.Password, "127.0.0.1", 41194)
	if err != nil {
		t.Fatal("client file was not built")
	}
	clientDir := t.TempDir()
	if err = writePrivate(filepath.Join(clientDir, "profile.ovpn"), profile.Config(), 0600); err != nil || writePrivate(filepath.Join(clientDir, "auth.txt"), profile.Password(), 0600) != nil {
		t.Fatal("fixture")
	}
	assertNoSecret(t, clientDir, password)
	deleteTestDevice("ovtntru0")
	deleteTestDevice("ovtntru1")
	_ = os.Remove(authPath)
	client := launchProfile(t, bin, clientDir, "ovtntru0")
	if err = client.WaitReady(12 * time.Second); err != nil {
		client.Stop()
		note("client " + classifyOpenVPNLog(filepath.Join(clientDir, "service.log")))
		note("auth " + authToken(authPath))
		failLog(t, "sealed account was not admitted", []string{filepath.Join(clientDir, "service.log")}, password)
	}
	waitAuth(t, authPath, "ok")
	client.Stop()
	note("trust-admitted")

	_ = os.Remove(authPath)
	bad := wrongPassword(password)
	defer clear(bad)
	secret := profile.Password()
	parts := bytes.SplitN(secret, []byte("\n"), 3)
	if len(parts) < 2 || len(parts[0]) == 0 {
		clear(secret)
		t.Fatal("fixture")
	}
	name := append([]byte(nil), parts[0]...)
	clear(secret)
	badAuth := append(append(append([]byte{}, name...), '\n'), bad...)
	badAuth = append(badAuth, '\n')
	clear(name)
	badDir := t.TempDir()
	if err = writePrivate(filepath.Join(badDir, "profile.ovpn"), profile.Config(), 0600); err != nil || writePrivate(filepath.Join(badDir, "auth.txt"), badAuth, 0600) != nil {
		clear(badAuth)
		t.Fatal("fixture")
	}
	clear(badAuth)
	rejected := launchProfile(t, bin, badDir, "ovtntru1")
	if rejected.WaitReady(8*time.Second) == nil {
		rejected.Stop()
		t.Fatal("wrong secret was admitted")
	}
	note("client " + classifyOpenVPNLog(filepath.Join(badDir, "service.log")))
	note("auth " + authToken(authPath))
	rejected.Stop()
	waitAuth(t, authPath, "reject")
	note("trust-rejected")

	reloads = openVPNInits(dir)
	restore()
	if !waitReinitialized(dir, reloads, 8*time.Second) || !productAlive(pid) {
		t.Fatal("listener did not return")
	}
	if body, readErr := os.ReadFile(filepath.Join(dir, "passwords")); readErr != nil || len(body) != 0 {
		t.Fatal("password file was not restored")
	}
	if body, readErr := os.ReadFile(filepath.Join(dir, "server.conf")); readErr != nil || !bytes.Equal(body, before["server.conf"]) {
		t.Fatal("listener config changed")
	}
	note("trust-restored")
}

func productPID(t *testing.T, dir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "service.pid"))
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || convErr != nil || pid < 2 || !productAlive(pid) {
		t.Fatal("installed service is not running")
	}
	cmd, readErr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if readErr != nil || !bytes.Contains(cmd, []byte("openvpn")) || !bytes.Contains(cmd, []byte(filepath.Join(dir, "server.conf"))) {
		t.Fatal("installed service is not the product process")
	}
	return pid
}

func productAlive(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

func openVPNInits(dir string) int {
	return bytes.Count(quietFile(filepath.Join(dir, "service.log")), []byte("Initialization Sequence Completed"))
}

func waitReinitialized(dir string, before int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if openVPNInits(dir) > before && waitProductUDP(2*time.Second) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func authToken(path string) string {
	reason := string(bytes.TrimSpace(readOrEmpty(path)))
	switch reason {
	case "", "ok", "reject", "cn-mismatch", "no-cn", "held":
		if reason == "" {
			return "none"
		}
		return reason
	default:
		return "other"
	}
}

func waitProductUDP(timeout time.Duration) bool {
	needle := []byte("00000000:A0EA")
	loopback := []byte("0100007F:A0EA")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		body, err := os.ReadFile("/proc/net/udp")
		if err == nil && bytes.Contains(body, needle) && !bytes.Contains(body, loopback) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func waitAuth(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if string(bytes.TrimSpace(readOrEmpty(path))) == want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	expectAuth(t, path, want)
}

func assertRegularSecret(t *testing.T, dir string, secret []byte) {
	t.Helper()
	if len(secret) == 0 {
		t.Fatal("fixture")
	}
	for _, name := range []string{"ca.crt", "server.crt", "server.key", "server.conf", "auth.sh"} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || bytes.Contains(body, secret) {
			t.Fatal("password stored outside the password file")
		}
	}
}

func recoverProduct(dir string) {
	if _, err := os.Stat(filepath.Join(dir, "server.conf")); err != nil {
		return
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		return
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "service.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	cmd := exec.Command(bin, "--cd", dir, "--config", filepath.Join(dir, "server.conf"), "--writepid", filepath.Join(dir, "service.pid"))
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if err = cmd.Start(); err != nil {
		_ = logFile.Close()
		return
	}
	_ = logFile.Close()
	note("trust-recovered")
}

func TestApplyTrustReloadsOnlyWhenTheCertificateChanges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: openvpn daemon test needs root")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal("openvpn is not installed")
	}
	dir := t.TempDir()
	if filepath.Clean(dir) == "/var/lib/apadana/openvpn" {
		t.Fatal("the product service was selected")
	}
	now := time.Date(2026, 11, 14, 16, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, sm, cm := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	leaf, password := issueServiceLeaf(t, key, am, sm, cm)
	defer clear(password)
	settings := Settings{Address: "127.0.0.1", Port: 11947, Device: "ovtnsrv1", Network: "10.77.21.0", Mask: "255.255.255.0"}
	if err = WriteService(dir, leaf, []Login{{Name: cm.ResourceID, Password: password}}, settings); err != nil {
		t.Fatal("service was not written")
	}
	conf, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil {
		t.Fatal("fixture")
	}
	server, err := Start(bin, dir)
	if err != nil {
		t.Fatal("service did not start")
	}
	defer server.Stop()
	am2 := am
	am2.AuthorityID = "88888888-8888-4888-8888-888888888888"
	sm2 := sm
	sm2.AuthorityID = am2.AuthorityID
	sm2.ServerID = "99999999-9999-4999-8999-999999999999"
	second := extraClient(now)
	authority, err := IssueAuthority(key, am2, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	sealed, err := IssueServer(key, authority, am2, sm2, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	leaf2, err := OpenServer(key, sm2, sealed)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClient(key, authority, am2, second, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	password2, err := OpenPassword(key, second, issued.Password)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(password2)
	before := openVPNInits(dir)
	if err = ApplyTrust(dir, leaf2, []Login{{Name: second.ResourceID, Password: password2}}); err != nil {
		t.Fatalf("reload trust: %v", err)
	}
	local := fmt.Sprintf("0100007F:%04X", settings.Port)
	reloaded := false
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if openVPNInits(dir) <= before {
			continue
		}
		raw, readErr := os.ReadFile("/proc/net/udp")
		if readErr != nil {
			t.Fatal("read UDP listeners")
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 1 && fields[1] == local {
				reloaded = true
				break
			}
		}
		if reloaded {
			break
		}
	}
	if !reloaded {
		t.Fatal("temporary service did not reload on its own UDP port")
	}
	if body, readErr := os.ReadFile(filepath.Join(dir, "server.conf")); readErr != nil || !bytes.Equal(body, conf) {
		t.Fatal("listener config changed")
	}
	fileKey := key
	profile, err := ClientFile(fileKey, second, issued.Certificate, issued.Password, "127.0.0.1", 11947)
	if err != nil {
		t.Fatal("client file was not built")
	}
	clientDir := t.TempDir()
	if writePrivate(filepath.Join(clientDir, "profile.ovpn"), profile.Config(), 0600) != nil || writePrivate(filepath.Join(clientDir, "auth.txt"), profile.Password(), 0600) != nil {
		t.Fatal("fixture")
	}
	deleteTestDevice("ovtntru2")
	_ = os.Remove(filepath.Join(dir, "auth-result"))
	client := launchProfile(t, bin, clientDir, "ovtntru2")
	if err = client.WaitReady(12 * time.Second); err != nil {
		client.Stop()
		failLog(t, "sealed account was not admitted", []string{filepath.Join(clientDir, "service.log")}, password2)
	}
	waitAuth(t, filepath.Join(dir, "auth-result"), "ok")
	client.Stop()
	held := openVPNInits(dir)
	if err = ApplyTrust(dir, leaf2, []Login{{Name: second.ResourceID, Password: password2}}); err != nil {
		t.Fatal("the same trust was refused")
	}
	time.Sleep(1500 * time.Millisecond)
	if openVPNInits(dir) != held {
		t.Fatal("an unchanged certificate reloaded the service")
	}
	if err = ApplyTrust(dir, leaf2, nil); err != nil {
		t.Fatal("the password file was not cleared")
	}
	time.Sleep(1500 * time.Millisecond)
	body, err := os.ReadFile(filepath.Join(dir, "passwords"))
	if err != nil || len(body) != 0 || openVPNInits(dir) != held {
		t.Fatal("clearing the password file reloaded the service")
	}
	_ = os.Remove(filepath.Join(dir, "auth-result"))
	rejectedDir := t.TempDir()
	if writePrivate(filepath.Join(rejectedDir, "profile.ovpn"), profile.Config(), 0600) != nil || writePrivate(filepath.Join(rejectedDir, "auth.txt"), profile.Password(), 0600) != nil {
		t.Fatal("fixture")
	}
	deleteTestDevice("ovtntru3")
	rejected := launchProfile(t, bin, rejectedDir, "ovtntru3")
	if rejected.WaitReady(8*time.Second) == nil {
		rejected.Stop()
		t.Fatal("a cleared password was admitted")
	}
	rejected.Stop()
	waitAuth(t, filepath.Join(dir, "auth-result"), "reject")
	deleteTestDevice("ovtntru2")
	deleteTestDevice("ovtntru3")
}
