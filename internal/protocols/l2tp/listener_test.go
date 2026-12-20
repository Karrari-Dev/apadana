package l2tp

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/command"
)

func TestProductConfigIsTheUDPListener(t *testing.T) {
	body := ProductConfig()
	if !ConfigAccepted(body) || !bytes.Contains(body, []byte("port = 1701\n")) || !bytes.Contains(body, []byte("listen-addr = 0.0.0.0\n")) || !bytes.Contains(body, []byte("force userspace = yes\n")) || !bytes.Contains(body, []byte("local ip = 10.73.0.1\n")) || !bytes.Contains(body, []byte("ip range = 10.73.0.2-10.73.255.254\n")) || !bytes.Contains(body, []byte("pppoptfile = /var/lib/apadana/l2tp/options.xl2tpd\n")) || bytes.Contains(body, []byte("require chap = yes")) {
		t.Fatal("product config")
	}
	opts := ProductPPPOptions()
	if !bytes.Contains(opts, []byte("require-mschap-v2\n")) || !bytes.Contains(opts, []byte("auth\n")) || !bytes.Contains(opts, []byte("refuse-pap\n")) || !bytes.Contains(opts, []byte("refuse-eap\n")) || !bytes.Contains(opts, []byte("refuse-mschap\n")) || !bytes.Contains(opts, []byte("ms-dns 8.8.8.8\n")) || !bytes.Contains(opts, []byte("ms-dns 1.1.1.1\n")) || !bytes.Contains(opts, []byte("noipv6\n")) || !bytes.Contains(opts, []byte("mtu 1280\n")) || !bytes.Contains(opts, []byte("mru 1280\n")) || bytes.Contains(opts, []byte("mtu 1400")) || bytes.Contains(opts, []byte("mru 1400")) || !bytes.Contains(opts, []byte("noccp\n")) || !bytes.Contains(opts, []byte("lcp-echo-interval 30\n")) || !bytes.Contains(opts, []byte("lcp-echo-failure 5\n")) || bytes.Contains(opts, []byte("require-chap")) {
		t.Fatal("product ppp options")
	}
	if bytes.Contains(body, []byte("443")) || bytes.Contains(ProductPPPOptions(), []byte("443")) || bytes.Contains(body, []byte("debug")) {
		t.Fatal("product config opened another port")
	}
}

func TestMergeChapKeepsForeignLines(t *testing.T) {
	secret := []byte("ABCDEFGHJKLMNPQRST23")
	existing := []byte("foreign * kept *\n")
	merged, err := MergeChap(existing, []Login{{Name: "l2tpuser", Password: secret}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(merged, existing) || !bytes.Contains(merged, []byte("l2tpuser * \""+string(secret)+"\" *\n")) || !bytes.HasPrefix(merged, existing) {
		t.Fatal("foreign line was not kept")
	}
	again, err := MergeChap(merged, []Login{{Name: "l2tpuser", Password: secret}})
	if err != nil || !bytes.Equal(again, merged) {
		t.Fatal("replacing the block changed the foreign line")
	}
	cleared, err := MergeChap(merged, nil)
	if err != nil || !bytes.Contains(cleared, existing) || bytes.Contains(cleared, secret) || !bytes.Contains(cleared, []byte("# APADANA-L2TP-BEGIN\n# APADANA-L2TP-END\n")) {
		t.Fatal("clearing the block removed the foreign line or left the password")
	}
}

func TestStaleCallIsTheRemovedLogin(t *testing.T) {
	secret := []byte("ABCDEFGHJKLMNPQRST23")
	allowed := []Login{{Name: "keptuser", Password: secret}}
	got := staleNames([]string{"keptuser", "olduser", "olduser", "x", "../x"}, allowed)
	if len(got) != 1 || got[0] != "olduser" {
		t.Fatal("the removed login was not the only call")
	}
	if len(staleNames(nil, allowed)) != 0 {
		t.Fatal("an empty record invented a call")
	}
	up := sessionUpScript()
	down := sessionDownScript()
	options := ProductPPPOptions()
	if bytes.Contains(up, []byte("443")) || bytes.Contains(down, []byte("443")) || bytes.Contains(options, []byte("443")) || bytes.Contains(options, []byte("500")) || bytes.Contains(options, []byte("4500")) {
		t.Fatal("the session scripts opened another port")
	}
	if bytes.Contains(up, []byte("password")) || bytes.Contains(down, []byte("password")) {
		t.Fatal("the session scripts expose a password")
	}
	if !bytes.Contains(options, []byte("ip-up-script /var/lib/apadana/l2tp/session-up\n")) || !bytes.Contains(options, []byte("ip-down-script /var/lib/apadana/l2tp/session-down\n")) {
		t.Fatal("the listener does not record the call")
	}
	if !bytes.Contains(up, []byte("/var/lib/apadana/l2tp/caps/$name")) || !bytes.Contains(up, []byte("kill \"$PPID\"")) || !bytes.Contains(up, []byte("/var/lib/apadana/l2tp/calls/$name")) || !bytes.Contains(up, []byte("/var/lib/apadana/ocserv/live/")) || !bytes.Contains(up, []byte("/var/lib/apadana/openvpn/names")) || !bytes.Contains(down, []byte("/var/lib/apadana/l2tp/live/$name/$PPID")) || !bytes.Contains(down, []byte("/var/lib/apadana/l2tp/final/$name")) {
		t.Fatal("the extra call is not refused at login")
	}
	pid, ok := pidLine([]byte("4034719\nppp0\n"))
	if !ok || pid != 4034719 {
		t.Fatal("the recorded call pid was rejected")
	}
	if iface, okIface := callIface([]byte("4034719\nppp0\n")); !okIface || iface != "ppp0" {
		t.Fatal("the recorded interface was rejected")
	}
	if _, okIface := callIface([]byte("4034719\neth0\n")); okIface {
		t.Fatal("another interface was accepted")
	}
	if _, ok = pidLine([]byte("1\n")); ok {
		t.Fatal("pid 1 was accepted")
	}
	live := []string{"/usr/sbin/pppd", "/dev/pts/0", "passive", "nodetach", "10.77.32.1:10.77.32.2", "refuse-pap", "auth", "name", "apadana", "file", "/var/lib/apadana/l2tp/options.xl2tpd"}
	if !pppdCommandAccepted(live) {
		t.Fatal("the product pppd was rejected")
	}
	if pppdCommandAccepted([]string{"/usr/sbin/pppd", "file", "/etc/ppp/options"}) || pppdCommandAccepted([]string{"xl2tpd", "file", "/var/lib/apadana/l2tp/options.xl2tpd"}) {
		t.Fatal("another pppd was accepted")
	}
}

func TestMergeChapRejectsABadFile(t *testing.T) {
	secret := []byte("ABCDEFGHJKLMNPQRST23")
	login := Login{Name: "l2tpuser", Password: secret}
	if _, err := MergeChap([]byte("# APADANA-L2TP-BEGIN\n"), []Login{login}); err == nil {
		t.Fatal("a broken block was accepted")
	}
	if _, err := MergeChap([]byte("l2tpuser * other *\n"), []Login{login}); err == nil {
		t.Fatal("a foreign line for the same name was accepted")
	}
	short := Login{Name: "l2tpuser", Password: []byte("abc")}
	if _, err := MergeChap(nil, []Login{short}); err == nil {
		t.Fatal("a short password was accepted")
	}
	many := make([]Login, command.MaxProtocolLogins+1)
	for i := range many {
		many[i] = Login{Name: fmt.Sprintf("user%03d", i), Password: secret}
	}
	if _, err := MergeChap(nil, many); err == nil {
		t.Fatal("too many logins were accepted")
	}
}

func TestSessionDownKeepsPPPDFinalCountersWhenInterfaceIsGone(t *testing.T) {
	root := t.TempDir()
	script := strings.ReplaceAll(string(sessionDownScript()), "/var/lib/apadana/", root+"/")
	script = strings.ReplaceAll(script, "/sys/class/net/", root+"/net/")
	path := filepath.Join(root, "session-down")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "l2tp", "calls", "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	call := fmt.Sprintf("%d\nppp7\n", os.Getpid())
	if err := os.WriteFile(filepath.Join(root, "l2tp", "calls", "alice", fmt.Sprint(os.Getpid())), []byte(call), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "PEERNAME=alice", "IFNAME=ppp7", "BYTES_SENT=18673208", "BYTES_RCVD=33157"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	entries, err := os.ReadDir(filepath.Join(root, "l2tp", "final", "alice"))
	if err != nil || len(entries) != 1 {
		t.Fatal("final counters were not kept", err)
	}
	body, _ := os.ReadFile(filepath.Join(root, "l2tp", "final", "alice", entries[0].Name()))
	if f := strings.Fields(string(body)); len(f) != 3 || f[1] != "33157" || f[2] != "18673208" {
		t.Fatalf("final counters %q", body)
	}
}
