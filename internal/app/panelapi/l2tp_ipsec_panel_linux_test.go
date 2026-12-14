//go:build linux

package panelapi

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPanelUserL2TPIPsecConnects(t *testing.T) {
	if os.Getenv("APADANA_L2TP_PANEL") != "1" {
		t.Skip()
	}
	if os.Geteuid() != 0 {
		t.Fatal("panel ipsec test needs root")
	}
	const username = "l2tpip1"
	if !panelSafeName(username) || !panelBound("udp", 1701, "07") || panelBound("tcp", 443, "0A") {
		t.Fatal("the product listener was not ready")
	}
	if strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-panel"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-local-node"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "apadana-charon"))) != "active" || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "strongswan-starter"))) == "active" {
		t.Fatal("the panel roles were not active")
	}
	foreignBefore := panelIPsecForeign()
	cfg := panelSpeedConfig(t)
	if panelSQL(t, cfg, "SELECT count(*) FROM l2tp_accounts") != "0" || panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") != "0" {
		t.Fatal("the listener was not empty")
	}
	adminUser, adminPass := panelAdmin(t)
	defer clear(adminPass)
	token := panelLogin(t, cfg, adminUser, adminPass)
	t.Cleanup(func() { clear(token) })
	beforeAccounts := panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts")
	var created panelCreated
	var secret, hostKey []byte
	var client, tunnel *exec.Cmd
	removed := false
	t.Cleanup(func() {
		panelL2TPStop(client)
		panelL2TPStop(tunnel)
		panelIPsecDown()
		clear(secret)
		clear(hostKey)
		_ = os.RemoveAll("/var/tmp/apadana-l2tp-ipsec")
		if !removed {
			panelRemoveUser(t, cfg, token, username, created)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if panelSQL(t, cfg, "SELECT count(*) FROM l2tp_accounts") == "0" && panelSQL(t, cfg, "SELECT count(*) FROM user_accounts WHERE username = '"+username+"' AND NOT deleted") == "0" && panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") == beforeAccounts {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if panelSQL(t, cfg, "SELECT count(*) FROM l2tp_accounts") != "0" || panelSQL(t, cfg, "SELECT count(*) || '|' || count(*) FILTER (WHERE deleted) FROM user_accounts") != beforeAccounts {
			t.Error("the temporary user stayed on the server")
		}
		if panelBound("tcp", 443, "0A") || strings.TrimSpace(string(panelCommand("systemctl", "is-active", "strongswan-starter"))) == "active" || panelIPsecForeign() != foreignBefore {
			t.Error("a closed port was opened")
		}
	})
	if !panelBound("udp", 500, "07") {
		t.Fatal("the product ipsec listener was not ready")
	}
	created = panelCreateL2TP(t, cfg, token, username)
	secret, hostKey = panelL2TPMaterial(t, cfg, token, created.id, username)
	if !panelL2TPPublished(username, 20*time.Second) {
		t.Fatal("the stored login was not published")
	}
	tunnel = panelIPsecTunnel(t, hostKey)
	if !panelIPsecUp(25*time.Second) || !panelAlive(tunnel) {
		t.Fatal("the ipsec session did not come up")
	}
	client = panelIPsecDial(t, username, secret)
	iface := panelL2TPIface(t, username, client, secret)
	if iface == "" || !panelAlive(client) || !panelAlive(tunnel) {
		t.Fatal("the call did not come up inside ipsec")
	}
	panelL2TPStop(client)
	panelL2TPStop(tunnel)
	client, tunnel = nil, nil
	panelRemoveUser(t, cfg, token, username, created)
	removed = true
}

func panelL2TPMaterial(t *testing.T, cfg Config, token []byte, id int64, username string) ([]byte, []byte) {
	t.Helper()
	path := "/api/v1/users/" + strconv.FormatInt(id, 10) + "/l2tp/export?node_id=1"
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, raw := panelRequest(t, cfg, "GET", path, nil, token)
		if status == 404 || status == 503 || status == 409 {
			clear(raw)
			time.Sleep(time.Second)
			continue
		}
		if status != 200 {
			clear(raw)
			t.Fatalf("the stored login was not ready status=%d", status)
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
			IpsecPSK string `json:"ipsec_psk"`
			Server   string `json:"server"`
			Config   string `json:"config"`
		}
		err := json.Unmarshal(raw, &body)
		clear(raw)
		secret := []byte(body.Password)
		hostKey := []byte(body.IpsecPSK)
		body.Password = ""
		body.IpsecPSK = ""
		body.Server = ""
		body.Config = ""
		if err != nil || body.Username != username || len(secret) != 20 || len(hostKey) != 32 || bytes.Equal(secret, hostKey) {
			clear(secret)
			clear(hostKey)
			time.Sleep(time.Second)
			continue
		}
		return secret, hostKey
	}
	t.Fatal("the host key was not issued")
	return nil, nil
}

func panelIPsecTunnel(t *testing.T, hostKey []byte) *exec.Cmd {
	t.Helper()
	panelIPsecDown()
	dir := "/var/tmp/apadana-l2tp-ipsec"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal("the proof directory was not ready")
	}
	secrets, err := os.Create(dir + "/client.secrets")
	if err != nil {
		t.Fatal("the proof directory was not ready")
	}
	_, err = secrets.Write(append([]byte(": PSK \""), append(append([]byte(nil), hostKey...), '"', '\n')...))
	_ = secrets.Close()
	if err != nil || os.Chmod(dir+"/client.secrets", 0o600) != nil {
		t.Fatal("the proof directory was not ready")
	}
	conf := "config setup\n\tuniqueids=never\n\nconn client\n\tauto=start\n\tkeyexchange=ikev1\n\tauthby=secret\n\ttype=transport\n\tleft=192.0.2.10\n\tleftprotoport=17/1701\n\tright=192.0.2.9\n\trightprotoport=17/1701\n\tike=aes256-sha256-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024!\n\tesp=aes256-sha256,aes128-sha1!\n\tforceencaps=yes\n\trekey=no\n"
	stroke := "stroke {\n\tsecrets_file = /etc/ipsec.d/client.secrets\n}\n"
	if os.WriteFile(dir+"/client-ipsec.conf", []byte(conf), 0o600) != nil || os.WriteFile(dir+"/client-stroke.conf", []byte(stroke), 0o600) != nil {
		t.Fatal("the proof directory was not ready")
	}
	if err = panelRun(t, "ip", "link", "add", "apipsec0", "type", "veth", "peer", "name", "apipsec1"); err != nil || panelRun(t, "ip", "netns", "add", "apip1") != nil || panelRun(t, "ip", "link", "set", "apipsec1", "netns", "apip1") != nil || panelRun(t, "ip", "addr", "add", "192.0.2.9/30", "dev", "apipsec0") != nil || panelRun(t, "ip", "link", "set", "apipsec0", "up") != nil || panelRun(t, "ip", "netns", "exec", "apip1", "ip", "addr", "add", "192.0.2.10/30", "dev", "apipsec1") != nil || panelRun(t, "ip", "netns", "exec", "apip1", "ip", "link", "set", "apipsec1", "up") != nil || panelRun(t, "ip", "netns", "exec", "apip1", "ip", "link", "set", "lo", "up") != nil {
		t.Fatal("the proof network was not ready")
	}
	cmd := exec.Command("ip", "netns", "exec", "apip1", "unshare", "--mount", "/bin/sh", "-c", "mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /etc/ipsec.d && cp /var/tmp/apadana-l2tp-ipsec/client.secrets /etc/ipsec.d/client.secrets && chmod 600 /etc/ipsec.d/client.secrets && mount --bind /var/tmp/apadana-l2tp-ipsec/client-stroke.conf /etc/strongswan.d/charon/zz-apadana.conf && exec /usr/lib/ipsec/starter --nofork --daemon charon --conf /var/tmp/apadana-l2tp-ipsec/client-ipsec.conf")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{"PATH=/usr/lib/ipsec:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = cmd.Stdout
	if err = cmd.Start(); err != nil {
		t.Fatal("the ipsec client did not start")
	}
	return cmd
}

func panelIPsecDial(t *testing.T, username string, secret []byte) *exec.Cmd {
	t.Helper()
	dir := "/var/tmp/apadana-l2tp-ipsec"
	options := "user " + username + "\npassword " + string(secret) + "\nname " + username + "\nremotename apadana\nnoauth\nrefuse-pap\nrefuse-eap\nnodefaultroute\nnoipdefault\nnobsdcomp\nnovj\nmtu 1400\nmru 1400\n"
	conf := "[global]\nport = 1701\nlisten-addr = 192.0.2.10\naccess control = no\n\n[lac proof]\nlns = 192.0.2.9\nredial = no\nautodial = yes\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = no\nname = " + username + "\npppoptfile = " + dir + "/options\nlength bit = yes\n"
	if os.WriteFile(dir+"/options", []byte(options), 0o600) != nil || os.WriteFile(dir+"/lac.conf", []byte(conf), 0o600) != nil {
		t.Fatal("the proof directory was not ready")
	}
	cmd := exec.Command("ip", "netns", "exec", "apip1", "xl2tpd", "-D", "-c", dir+"/lac.conf", "-p", dir+"/lac.pid", "-C", dir+"/lac.ctl")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal("the client did not start")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addr, err := net.ResolveUnixAddr("unixgram", dir+"/lac.ctl")
		if err == nil {
			conn, dialErr := net.DialUnix("unixgram", nil, addr)
			if dialErr == nil {
				_, _ = conn.Write([]byte("c proof"))
				_ = conn.Close()
				return cmd
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return cmd
}

func panelIPsecUp(wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		out := panelQuiet("ipsec", "status")
		up := bytes.Contains(out, []byte("ESTABLISHED"))
		clear(out)
		if up {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

func panelIPsecDown() {
	panelCommand("ip", "netns", "del", "apip1")
	panelCommand("ip", "link", "del", "apipsec0")
}

type panelIPsecStamp struct {
	size int64
	mod  int64
	ok   bool
}

func panelIPsecForeign() [3]panelIPsecStamp {
	var out [3]panelIPsecStamp
	for i, path := range []string{"/etc/ipsec.conf", "/etc/ipsec.secrets", "/etc/swanctl/swanctl.conf"} {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		out[i] = panelIPsecStamp{size: info.Size(), mod: info.ModTime().UnixNano(), ok: true}
	}
	return out
}
