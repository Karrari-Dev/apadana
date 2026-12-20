package nodeagent

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMergeNodeChapKeepsForeignLines(t *testing.T) {
	foreign := []byte("# office vpn\noffice * keep *\n")
	block := []byte("alice * My Pass 123 *\n#GATE bob * secret *\n")
	once, err := mergeNodeChap(foreign, block)
	if err != nil {
		t.Fatal(err)
	}
	twice, err := mergeNodeChap(once, block)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(once, twice) {
		t.Fatalf("not idempotent\n%s\n%s", once, twice)
	}
	if !bytes.Contains(once, []byte("office * keep *\n")) || !bytes.Contains(once, []byte("# office vpn\n")) {
		t.Fatalf("foreign line dropped\n%s", once)
	}
	if !bytes.Contains(once, []byte(nodeChapBegin)) || !bytes.Contains(once, []byte("alice * My Pass 123 *\n")) || !bytes.Contains(once, []byte("#GATE bob * secret *\n")) || !bytes.Contains(once, []byte(nodeChapEnd)) {
		t.Fatalf("block missing\n%s", once)
	}
	outside, err := nodeChapOutside(once)
	if err != nil || bytes.Contains(outside, []byte("alice")) || !bytes.Contains(outside, []byte("office * keep *")) {
		t.Fatalf("outside %q %v", outside, err)
	}
	cleared, err := mergeNodeChap(once, nil)
	if err != nil || bytes.Contains(cleared, []byte("alice")) || !bytes.Contains(cleared, []byte("office * keep *")) {
		t.Fatalf("clear %q %v", cleared, err)
	}
}

func TestUninstallRemovesOnlyTheAgentChapBlock(t *testing.T) {
	marked, err := mergeNodeChap([]byte("friend * stay *\n"), []byte("alice * new *\n"))
	if err != nil {
		t.Fatal(err)
	}
	kept, drop, err := chapWithoutNodeBlock(marked)
	if err != nil || drop || bytes.Contains(kept, []byte("alice")) || !bytes.Contains(kept, []byte("friend * stay *")) {
		t.Fatalf("marked uninstall %v %v %q", err, drop, kept)
	}
	only, err := mergeNodeChap(nil, []byte("alice * new *\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, drop, err = chapWithoutNodeBlock(only); err != nil || !drop {
		t.Fatalf("own block stayed %v %v", err, drop)
	}
	other := []byte("friend * stay *\n")
	kept, drop, err = chapWithoutNodeBlock(other)
	if err != nil || drop || !bytes.Equal(kept, other) {
		t.Fatalf("unrelated file changed %v %v %q", err, drop, kept)
	}
}

func TestNodeDropInIsIdempotent(t *testing.T) {
	if strokeNeedsWrite(nil) != true || strokeNeedsWrite(nodeStroke()) {
		t.Fatal("stroke write decision")
	}
	if !bytes.Contains(nodeStroke(), []byte("secrets_file = /var/lib/apadana/node/l2tp/ipsec.secrets\n")) || bytes.Contains(nodeStroke(), []byte("/etc/ipsec")) {
		t.Fatal(string(nodeStroke()))
	}
	if appArmorNeedsLine(nil) != true || appArmorNeedsLine(nodeAppArmorAllow()) {
		t.Fatal("apparmor decision")
	}
	kept := []byte("  /usr/lib/ipsec/charon mr,\n")
	stripped := stripMarkedLine(append(kept, nodeAppArmorAllow()...), nodeAppArmorAllow())
	if !bytes.Equal(stripped, kept) {
		t.Fatalf("stripped %q", stripped)
	}
	if stripMarkedLine(stripped, nodeAppArmorAllow()) == nil || !bytes.Equal(stripMarkedLine(stripped, nodeAppArmorAllow()), kept) {
		t.Fatal("second strip")
	}
	if stripMarkedLine(nodeAppArmorAllow(), nodeAppArmorAllow()) != nil {
		t.Fatal("only our line stayed")
	}
}

func TestNodeUnitsAreHardened(t *testing.T) {
	cfg := Config{Protocols: []string{"wireguard", "openvpn", "anyconnect", "l2tp"}}
	units := renderNodeUnits(cfg)
	agent := units["apadana-agent.service"]
	for _, part := range []string{
		"ProtectSystem=strict\n",
		"ProtectHome=yes\n",
		"PrivateTmp=yes\n",
		"NoNewPrivileges=yes\n",
		"ProtectKernelTunables=no\n",
		"CapabilityBoundingSet=CAP_NET_ADMIN\n",
		"ReadWritePaths=/var/lib/apadana/node /etc/apadana /etc/ppp /etc/strongswan.d/charon /etc/apparmor.d/local /etc/sysctl.d /etc/systemd/system\n",
	} {
		if !strings.Contains(agent, part) {
			t.Fatalf("agent missing %q\n%s", part, agent)
		}
	}
	if strings.Contains(agent, "CAP_SYS_ADMIN") || strings.Contains(agent, "CAP_NET_RAW") || strings.Contains(agent, "CAP_NET_BIND_SERVICE") {
		t.Fatal(agent)
	}
	ipsec := units["apadana-node-ipsec.service"]
	if !strings.Contains(ipsec, "ExecStart=/usr/lib/ipsec/starter --nofork --daemon charon --conf /var/lib/apadana/node/l2tp/ipsec.conf\n") || strings.Contains(ipsec, "ipsec start") || strings.Contains(ipsec, "/etc/ipsec.conf") {
		t.Fatal(ipsec)
	}
	if !strings.Contains(ipsec, "ProtectSystem=strict\n") || !strings.Contains(ipsec, "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n") || !strings.Contains(ipsec, "NoNewPrivileges=yes\n") {
		t.Fatal(ipsec)
	}
	l2tp := units["apadana-node-l2tp.service"]
	if !strings.Contains(l2tp, "ExecStart=/var/lib/apadana/node/l2tp-start.sh\n") || !strings.Contains(l2tp, "RuntimeDirectory=xl2tpd\n") || !strings.Contains(l2tp, "ReadWritePaths=/var/lib/apadana/node /run /var/run\n") || !strings.Contains(l2tp, "TasksMax=512\n") {
		t.Fatal(l2tp)
	}
	if !strings.Contains(units["apadana-node-openvpn.service"], "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n") || !strings.Contains(units["apadana-node-wg.service"], "CapabilityBoundingSet=CAP_NET_ADMIN\n") {
		t.Fatal("listener caps")
	}
}

func TestRenderedUnitsVerify(t *testing.T) {
	bin, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	cfg := Config{Protocols: []string{"wireguard", "openvpn", "anyconnect", "l2tp"}}
	var args []string
	for name, body := range renderNodeUnits(cfg) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		args = append(args, path)
	}
	out, err := exec.Command(bin, append([]string{"verify", "--man=no"}, args...)...).CombinedOutput()
	if _, statErr := os.Stat("/run/systemd"); err != nil && os.Geteuid() != 0 && errors.Is(statErr, fs.ErrNotExist) && strings.TrimSpace(string(out)) == "Failed to create directory '/run/systemd/': Permission denied" {
		t.Logf("systemd-analyze verify needs /run/systemd, which this unprivileged host lacks; verifying as a user manager")
		user := exec.Command(bin, append([]string{"verify", "--man=no", "--user"}, args...)...)
		user.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+t.TempDir())
		out, err = user.CombinedOutput()
		t.Logf("%s", out)
	}
	var left []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "is not executable:") {
			continue
		}
		left = append(left, line)
	}
	if err != nil && len(left) > 0 {
		t.Fatalf("%v\n%s", err, strings.Join(left, "\n"))
	}
}
