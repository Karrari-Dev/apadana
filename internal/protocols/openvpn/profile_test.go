package openvpn

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestClientFileRendersBothSecrets(t *testing.T) {
	now := time.Date(2026, 11, 14, 3, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, cm := authorityMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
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
	profile, err := ClientFile(key, cm, issued.Certificate, issued.Password, "127.0.0.1", 1194)
	if err != nil {
		t.Fatal("profile was not rendered")
	}
	config, secret := profile.Config(), profile.Password()
	defer clear(config)
	defer clear(secret)
	if fmt.Sprint(profile) != redacted || strings.Contains(fmt.Sprint(profile), string(password)) || strings.Contains(fmt.Sprintf("%#v", profile), cm.ResourceID) {
		t.Fatal("profile formatting revealed a secret")
	}
	if bytes.Contains(config, password) || !bytes.Equal(secret, []byte(cm.ResourceID+"\n"+string(password)+"\n")) || bytes.Contains(config, []byte("auth-user-pass ")) || !bytes.Contains(config, []byte("auth-user-pass\n")) || bytes.Contains(config, []byte("auth.txt")) || !bytes.Contains(config, []byte("remote 127.0.0.1 1194\n")) || !bytes.Contains(config, []byte("dev tun\n")) || !bytes.Contains(config, []byte("tun-mtu 1400\n")) || !bytes.Contains(config, []byte("mssfix 1360\n")) {
		t.Fatal("profile did not separate the password")
	}
	if !bytes.Contains(config, []byte("proto udp\nexplicit-exit-notify 1\n")) || bytes.Count(config, []byte("explicit-exit-notify")) != 1 {
		t.Fatal("a udp profile does not announce its exit")
	}
	if bytes.Count(config, []byte("BEGIN CERTIFICATE")) != 2 || !bytes.Contains(config, []byte("BEGIN PRIVATE KEY")) || bytes.Contains(config, []byte("/var/lib/apadana")) || bytes.Contains(config, []byte("redirect-gateway")) {
		t.Fatal("profile shape changed")
	}
	if _, err = ClientFile(key, cm, issued.Password, issued.Certificate, "127.0.0.1", 1194); err == nil {
		t.Fatal("swapped secrets were rendered")
	}
	var other [32]byte
	other[0] = 7
	if _, err = ClientFile(other, cm, issued.Certificate, issued.Password, "127.0.0.1", 1194); err == nil {
		t.Fatal("another key opened the profile")
	}
	for _, host := range []string{"", "bad host", "127.0.0.1\n", "/tmp/x"} {
		if _, err = ClientFile(key, cm, issued.Certificate, issued.Password, host, 1194); err == nil {
			t.Fatal("bad endpoint was rendered")
		}
	}
	if _, err = ClientFile(key, cm, issued.Certificate, issued.Password, "vpn.example.test", 0); err == nil {
		t.Fatal("bad port was rendered")
	}
	if _, err = ClientFile(key, cm, issued.Certificate, issued.Password, "vpn.example.test", 1194); err != nil || !bytes.Contains(profileFrom(t, key, cm, issued, "vpn.example.test", 1194), []byte("remote vpn.example.test 1194\n")) {
		t.Fatal("hostname endpoint was rejected")
	}
}

func TestClientFileKeepsAPasswordThatMatchesTheLogin(t *testing.T) {
	now := time.Date(2026, 11, 14, 3, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, cm := authorityMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("fixture")
	}
	issued, err := IssueClientPassword(key, authority, am, cm, []byte("1234"), rand.Reader)
	if err != nil {
		t.Fatal("a four digit password was rejected")
	}
	profile, err := ClientFileNamed(key, cm, issued.Certificate, issued.Password, "127.0.0.1", 1194, "1234")
	if err != nil {
		t.Fatal("a password equal to the login was rejected")
	}
	secret := profile.Password()
	defer clear(secret)
	if !bytes.Equal(secret, []byte("1234\n1234\n")) {
		t.Fatal("the login password was not kept")
	}
}

func profileFrom(t *testing.T, key [32]byte, m Material, issued Issued, host string, port int) []byte {
	t.Helper()
	profile, err := ClientFile(key, m, issued.Certificate, issued.Password, host, port)
	if err != nil {
		t.Fatal("profile was not rendered")
	}
	body := profile.Config()
	t.Cleanup(func() { clear(body); clear(profile.Password()) })
	return body
}
