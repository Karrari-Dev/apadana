//go:build linux

package ocserv

import (
	"bytes"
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

func TestTemporaryAnyConnectKeepsItsSpeed(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: ocserv speed test needs root")
	}
	for _, name := range []string{"ocserv", "ocpasswd", "openconnect", "occtl", "tc", "ip"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatal("ocserv speed tools are missing")
		}
	}
	if speedLinkExists("ocstmp0") || speedLinkExists("iocstmp0") {
		t.Fatal("the temporary tunnel was already present")
	}
	beforeNames := speedNetNames()
	productPortOpen := speedListenerOpen(ProductSettings().Port)
	productDevice := speedLinkExists("apocs0")
	beforeRoute := speedCommand("ip", "route", "show", "default")
	beforeWG := speedCommand("tc", "qdisc", "show", "dev", "apdwg0")
	beforeOpenVPN := speedCommand("tc", "qdisc", "show", "dev", "apovpn0")
	beforeAnyConnect := speedCommand("tc", "qdisc", "show", "dev", "apocs0")
	beforePanel := speedCommand("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service")
	beforeNode := speedCommand("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service")
	beforeProduct := speedFileSize("/var/lib/apadana/ocserv/passwd")
	beforeOpenVPNPasswords := speedFileSize("/var/lib/apadana/openvpn/passwords")
	enabled, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
	if !bytes.Contains(enabled, []byte("masked")) {
		t.Fatal("the distro ocserv unit is not masked")
	}
	wgLink := speedCommand("ip", "-o", "link", "show", "dev", "apdwg0")
	openLink := speedCommand("ip", "-o", "link", "show", "dev", "apovpn0")
	if !bytes.Contains(wgLink, []byte(",UP")) && !bytes.Contains(wgLink, []byte("<UP")) || !bytes.Contains(openLink, []byte(",UP")) && !bytes.Contains(openLink, []byte("<UP")) {
		t.Fatal("an installed tunnel is down")
	}
	t.Cleanup(func() {
		for addedName := range speedNetNames() {
			if _, known := beforeNames[addedName]; known {
				continue
			}
			if strings.HasPrefix(addedName, "ocstmp") || addedName == "iocstmp0" || addedName == "tun0" {
				_ = exec.Command("ip", "link", "delete", "dev", addedName).Run()
			}
		}
		if speedLinkExists("apocs0") != productDevice {
			t.Error("the product tunnel changed")
		}
		if speedListenerOpen(ProductSettings().Port) != productPortOpen {
			t.Error("the product listener changed")
		}
		if speedListenerOpen(443) {
			t.Error("port 443 was opened")
		}
		if !bytes.Equal(speedCommand("tc", "qdisc", "show", "dev", "apdwg0"), beforeWG) || !bytes.Equal(speedCommand("tc", "qdisc", "show", "dev", "apovpn0"), beforeOpenVPN) || !bytes.Equal(speedCommand("tc", "qdisc", "show", "dev", "apocs0"), beforeAnyConnect) {
			t.Error("an installed queue changed")
		}
		if speedFileSize("/var/lib/apadana/ocserv/passwd") != beforeProduct || speedFileSize("/var/lib/apadana/openvpn/passwords") != beforeOpenVPNPasswords {
			t.Error("an installed password file changed")
		}
		if !bytes.Equal(speedCommand("ip", "route", "show", "default"), beforeRoute) {
			t.Error("the default route changed")
		}
		if !bytes.Equal(speedCommand("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-panel.service"), beforePanel) || !bytes.Equal(speedCommand("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "apadana-local-node.service"), beforeNode) {
			t.Error("panel or local node restarted")
		}
		again, _ := exec.Command("systemctl", "is-enabled", "ocserv").Output()
		if !bytes.Contains(again, []byte("masked")) {
			t.Error("the distro ocserv unit changed")
		}
	})

	name := "33333333-3333-4333-8333-333333333333"
	password := bytes.Repeat([]byte("a"), passwordLength)
	defer clear(password)
	port := speedFreePort(t)
	dir := t.TempDir()
	if err := WriteService(dir, name, password, Settings{Address: "127.0.0.1", Port: port, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}); err != nil {
		t.Fatal("temporary service was not written")
	}
	server, err := Start(dir, port)
	if err != nil {
		t.Fatal("temporary listener did not start")
	}
	defer server.Stop()
	pin := speedCertPin(t, filepath.Join(dir, "server.crt"))
	client := speedStartClient(t, name, password, pin, port)
	defer speedStopClient(client)
	address := ""
	device := ""
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		out, readErr := server.occtl(true, "show", "user", name)
		parsed, parseErr := parseUserAddresses(out)
		if readErr == nil && parseErr == nil && len(parsed[name]) == 1 {
			address = parsed[name][0].Address
			device = parsed[name][0].Device
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err = speedTarget(device, "10.77.41.0", address); err != nil {
		t.Fatal("the temporary session had no tunnel address")
	}
	rate := int64(64)
	if err = server.ApplySpeeds([]SpeedLimit{{Name: name, Kbps: &rate}}); err != nil {
		t.Fatal("speed was not applied")
	}
	token, ok := classToken(address)
	filter := speedCommand("tc", "filter", "show", "dev", device)
	upload := speedCommand("tc", "filter", "show", "dev", "iocstmp0")
	class := speedCommand("tc", "class", "show", "dev", device)
	if !ok || !bytes.Contains(filter, []byte("classid 1:"+token)) || !bytes.Contains(filter, []byte(address)) || !bytes.Contains(upload, []byte("classid 1:"+token)) || !bytes.Contains(class, []byte("64Kbit")) && !bytes.Contains(class, []byte("64kbit")) {
		t.Fatal("speed was not installed")
	}
	if bytes.Contains(speedCommand("tc", "filter", "show", "dev", "apovpn0"), []byte(address)) || bytes.Contains(speedCommand("tc", "filter", "show", "dev", "apdwg0"), []byte(address)) {
		t.Fatal("speed was installed on another tunnel")
	}
	if err = server.ApplySpeeds([]SpeedLimit{{Name: name}}); err != nil {
		t.Fatal("speed was not cleared")
	}
	if bytes.Contains(speedCommand("tc", "filter", "show", "dev", device), []byte(address)) || bytes.Contains(speedCommand("tc", "filter", "show", "dev", "iocstmp0"), []byte(address)) {
		t.Fatal("cleared speed stayed installed")
	}
}

func speedStartClient(t *testing.T, username string, password []byte, pin string, port int) *exec.Cmd {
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
				clear(buf.Bytes())
				t.Fatal("the client output contained the password")
			}
			return cmd
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	clear(buf.Bytes())
	t.Fatal("stored password was not admitted")
	return nil
}

func speedStopClient(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

func speedCertPin(t *testing.T, path string) string {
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

func speedFreePort(t *testing.T) int {
	t.Helper()
	product := ProductSettings().Port
	for range 8 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal("no free port")
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if port < 1024 || port > 65534 || port == 443 || port == 8443 || port == 41194 || port == 51820 || port == product || port+1 == 443 || port+1 == 8443 || port+1 == 41194 || port+1 == 51820 || port+1 == product {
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

func speedNetNames() map[string]struct{} {
	entries, err := os.ReadDir("/sys/class/net")
	names := map[string]struct{}{}
	if err != nil {
		return names
	}
	for _, entry := range entries {
		names[entry.Name()] = struct{}{}
	}
	return names
}

func speedLinkExists(name string) bool {
	info, err := os.Lstat("/sys/class/net/" + name)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func speedListenerOpen(port int) bool {
	return speedHasListen("/proc/net/tcp", port, "0A") || speedHasListen("/proc/net/udp", port, "07")
}

func speedHasListen(path string, port int, state string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	needle := ":" + speedHexPort(port)
	for _, line := range bytes.Split(raw, []byte("\n")) {
		fields := bytes.Fields(line)
		if len(fields) < 4 || !bytes.HasSuffix(fields[1], []byte(needle)) || !bytes.Equal(fields[3], []byte(state)) {
			continue
		}
		return true
	}
	return false
}

func speedHexPort(port int) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[(port>>12)&15], digits[(port>>8)&15], digits[(port>>4)&15], digits[port&15]})
}

func speedCommand(name string, args ...string) []byte {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, _ := cmd.CombinedOutput()
	return out
}

func speedFileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return info.Size()
}
