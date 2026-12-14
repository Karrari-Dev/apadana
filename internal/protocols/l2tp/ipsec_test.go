package l2tp

import (
	"bytes"
	"strings"
	"testing"
)

func TestIPsecPlanKeepsTheHostKeySeparate(t *testing.T) {
	const userPassword = "zzzzzzzzzzzzzzzzzzzz"
	psk := []byte("abcdefghijabcdefghijabcdefghijab")
	if !HostPSKAccepted(psk) || !HostPSKAccepted([]byte(userPassword)) || HostPSKAccepted([]byte("bad\"key")) || HostPSKAccepted([]byte("abc")) || IPsecConfigAccepted(nil) {
		t.Fatal("host key shape")
	}
	body := IPsecConfig()
	if !IPsecConfigAccepted(body) || !bytes.Contains(body, []byte("keyexchange=ikev1\n")) || !bytes.Contains(body, []byte("type=transport\n")) || !bytes.Contains(body, []byte("leftprotoport=17/1701\n")) || bytes.Contains(body, []byte("443")) || bytes.Contains(body, []byte("/etc/ipsec")) {
		t.Fatal("connection")
	}
	secrets, err := IPsecSecrets(psk)
	if err != nil || !bytes.Contains(secrets, psk) || bytes.Contains(secrets, []byte(userPassword)) || bytes.Contains(secrets, []byte("443")) {
		t.Fatal("secrets")
	}
	if _, err = IPsecSecrets([]byte("bad\"key")); err == nil {
		t.Fatal("a quoted key was accepted as the host key")
	}
	daemon := IPsecDaemonConfig()
	if !bytes.Equal(daemon, []byte("stroke {\n\tsecrets_file = /var/lib/apadana/l2tp/ipsec.secrets\n}\n")) || bytes.Contains(daemon, psk) || strings.Contains(string(daemon), "/etc/ipsec.conf") || bytes.Contains(daemon, []byte("load_modular")) {
		t.Fatal("daemon")
	}
	allow := IPsecAppArmorAllow()
	if !bytes.Contains(allow, []byte("/var/lib/apadana/l2tp/ipsec.secrets r,")) || bytes.Contains(allow, psk) || bytes.Contains(allow, []byte("/etc/ipsec.conf")) {
		t.Fatal("apparmor")
	}
	if _, err = HostPSK(t.TempDir()); err == nil {
		t.Fatal("a foreign directory was accepted")
	}
}
