package ocserv

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
)

func TestTypedPasswordAllowsFourCharacters(t *testing.T) {
	if !PasswordAccepted([]byte("abcd")) || PasswordAccepted([]byte("abc")) || !PasswordAccepted([]byte("1234")) || !PasswordAccepted([]byte("user_01")) || !PasswordAccepted([]byte("My Pass 123")) || !PasswordAccepted(bytes.Repeat([]byte("a"), typedPasswordMax)) || PasswordAccepted(bytes.Repeat([]byte("a"), typedPasswordMax+1)) || PasswordAccepted([]byte("12\n4")) {
		t.Fatal("typed password length changed")
	}
	sealed, err := SealPassword(testKey(), testMaterial(), []byte("abcd"), bytes.NewReader(bytes.Repeat([]byte{3}, 32)))
	if err != nil || len(sealed.Ciphertext) != 20 {
		t.Fatal("a four character password was not sealed")
	}
}

func TestClientFileKeepsThePasswordOut(t *testing.T) {
	key := testKey()
	material := testMaterial()
	sealed, err := Issue(key, material, rand.Reader)
	if err != nil {
		t.Fatal("password was not sealed")
	}
	plain, err := OpenPassword(key, material, sealed)
	if err != nil {
		t.Fatal("password did not open")
	}
	defer clear(plain)
	profile, err := ClientFile(key, material, sealed, "127.0.0.1", 11948)
	if err != nil {
		t.Fatal("profile was not rendered")
	}
	config, secret := profile.Config(), profile.Password()
	defer clear(config)
	defer clear(secret)
	if fmt.Sprint(profile) != redacted || strings.Contains(fmt.Sprint(profile), string(plain)) || strings.Contains(fmt.Sprintf("%#v", profile), material.ResourceID) {
		t.Fatal("profile formatting revealed a secret")
	}
	if bytes.Contains(config, plain) || !bytes.Equal(secret, []byte(material.ResourceID+"\n"+string(plain)+"\n")) || !bytes.Contains(config, []byte("password-file auth.txt\n")) || !bytes.Contains(config, []byte("host 127.0.0.1\nport 11948\n")) {
		t.Fatal("profile did not separate the password")
	}
	var other [32]byte
	other[0] = 9
	if _, err = OpenPassword(other, material, sealed); err == nil {
		t.Fatal("another key opened the password")
	}
	if _, err = ClientFile(key, material, sealed, "bad host", 11948); err == nil || validSettings(Settings{Address: "0.0.0.0", Port: 11948, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"}) {
		t.Fatal("a public listener was accepted")
	}
	if !validSettings(ProductSettings()) {
		t.Fatal("the product listener was rejected")
	}
	for _, settings := range []Settings{
		{Address: "127.0.0.1", Port: 443, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 8443, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 41194, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 51820, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 11948, Device: "apovpn0", Network: "10.77.41.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 11948, Device: "apdwg0", Network: "10.77.41.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.77.30.0", Mask: "255.255.255.0"},
		{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.66.10.0", Mask: "255.255.255.0"},
	} {
		if validSettings(settings) {
			t.Fatal("a product port, device, or pool was accepted")
		}
	}
	body := renderConfig("/tmp/ocserv-proof", Settings{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"})
	if !strings.Contains(body, "listen-host = 127.0.0.1\n") || !strings.Contains(body, "max-clients = 4\n") || !strings.Contains(body, "max-same-clients = 2\n") || !strings.Contains(body, "no-route = 0.0.0.0/0.0.0.0\n") || strings.Count(body, "0.0.0.0") != 2 || !strings.Contains(body, "%SERVER_PRECEDENCE") || !strings.Contains(body, "use-occtl = true\n") || !strings.Contains(body, "occtl-socket-file = /tmp/ocserv-proof/occtl.sock\n") || !strings.Contains(body, "connect-script = /tmp/ocserv-proof/connect\n") || strings.Contains(body, string(plain)) {
		t.Fatal("temporary config shape changed")
	}
	product := renderConfig("/tmp/ocserv-proof", ProductSettings())
	if !strings.Contains(product, "listen-host = 0.0.0.0\n") || !strings.Contains(product, "max-clients = 0\n") || !strings.Contains(product, "max-same-clients = 0\n") || !strings.Contains(product, "tcp-port = 41143\n") || !strings.Contains(product, "udp-port = 41143\n") || !strings.Contains(product, "device = apocs0\n") || !strings.Contains(product, "ipv4-network = 10.72.0.0\n") || !strings.Contains(product, "route = default\n") || !strings.Contains(product, "tunnel-all-dns = true\n") || strings.Contains(product, "no-route = 0.0.0.0/0.0.0.0\n") || strings.Contains(product, "ocstmp0") || strings.Contains(product, "10.77.41.0") || strings.Contains(product, "tcp-port = 443\n") || strings.Contains(product, string(plain)) {
		t.Fatal("the product listener shape changed")
	}
	if validCertificateName("bad host") || validCertificateName("127.0.0.1") || validCertificateName("0.0.0.0") || !validCertificateName("192.0.2.1") || !validCertificateName("vpn.example.test") {
		t.Fatal("certificate name rule changed")
	}
	if !reservedDirectory("/var/lib/apadana/openvpn") || !reservedDirectory("/etc/ocserv") || reservedDirectory("/tmp/ocserv-proof") {
		t.Fatal("directory guard changed")
	}
}

func testKey() [32]byte {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func testMaterial() Material {
	return Material{
		KeyID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", PasswordID: "44444444-4444-4444-8444-444444444444",
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: 1_700_000_000,
	}
}
