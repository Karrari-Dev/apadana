package nodeagent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestOpenVPNClientFileCarriesTheUserCertificate(t *testing.T) {
	ca, key := testCA(t)
	certPEM, keyPEM, err := issueClientPair(ca, key, "alice")
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	if !clientCertUsable(ca, certPEM, keyPEM, "alice") {
		t.Fatal("issued client certificate was rejected")
	}
	file, err := openVPNClientFile("udp", "203.0.113.10", 41194, string(caPEM), string(certPEM), string(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"<ca>\n", "<cert>\n", "<key>\n", "proto udp\nexplicit-exit-notify 1\n", "remote 203.0.113.10 41194\n", "remote-cert-tls server\n", "auth-user-pass\n", "tun-mtu 1400\n", "mssfix 1360\n", "block-ipv6\n"} {
		if !strings.Contains(file, part) {
			t.Fatalf("missing %q", part)
		}
	}
	if strings.Contains(file, "secret-pass") || strings.Contains(file, "/var/lib/apadana") || strings.Contains(file, "auth-user-pass ") {
		t.Fatal("client file exposed a secret or a disk path")
	}
	tcp, err := openVPNClientFile("tcp", "203.0.113.10", 41194, string(caPEM), string(certPEM), string(keyPEM))
	if err != nil || !strings.Contains(tcp, "proto tcp\n") || strings.Contains(tcp, "explicit-exit-notify") {
		t.Fatal("a tcp client file must not carry explicit-exit-notify")
	}
	if _, err = openVPNClientFile("udp", "  ", 41194, string(caPEM), string(certPEM), string(keyPEM)); err == nil {
		t.Fatal("empty address produced a file")
	}
	other, otherKey := testCA(t)
	if clientCertUsable(other, certPEM, keyPEM, "alice") || clientCertUsable(ca, certPEM, keyPEM, "bob") {
		t.Fatal("a foreign certificate was accepted")
	}
	_ = otherKey
}

func TestOpenVPNServerRequiresTheClientCertificate(t *testing.T) {
	body := openVPNServerConfig(41194, "udp", "/var/lib/apadana/node/openvpn")
	for _, line := range []string{"verify-client-cert require\n", "remote-cert-tls client\n", "ecdh-curve prime256v1\n", "data-ciphers-fallback AES-256-GCM\n", "cipher AES-256-GCM\n", "tls-version-min 1.2\n", "tmp-dir /var/lib/apadana/node/openvpn\n", "username-as-common-name\n", "duplicate-cn\n", "reneg-sec 0\n"} {
		if !strings.Contains(body, line) {
			t.Fatalf("missing %q", line)
		}
	}
	if strings.Contains(body, "verify-client-cert none") {
		t.Fatal("server still skips the client certificate")
	}
}

func TestClientFilesMatchThePanelShape(t *testing.T) {
	anyconnect := anyConnectClientFile("203.0.113.10", 41143, "alice")
	if anyconnect != "host 203.0.113.10\nport 41143\nusername alice\npassword-file auth.txt\n" || strings.Contains(anyconnect, "host =") || strings.Contains(anyconnect, "secret") {
		t.Fatal(anyconnect)
	}
	l2tp := l2tpClientFile("203.0.113.10", "alice")
	if l2tp != "server 203.0.113.10\nusername alice\n" || strings.Contains(l2tp, "=") {
		t.Fatal(l2tp)
	}
	if publishClientFiles("") || publishClientFiles("  ") || !publishClientFiles("203.0.113.10") {
		t.Fatal("empty address was publishable")
	}
}

func TestNodeWipeRemovesForwardingAndIPsec(t *testing.T) {
	joined := ""
	for _, command := range nodeWipeCommands() {
		joined += strings.Join(command, " ") + "\n"
	}
	for _, part := range []string{"ip link del apnode0\n", "ip link del apnodeov0\n", "ip link del apnodecs0\n", "nft delete table inet apadana_node\n"} {
		if !strings.Contains(joined, part) {
			t.Fatalf("missing %q", part)
		}
	}
	if strings.Contains(joined, "ipsec stop") || strings.Contains(joined, "/etc/ipsec") {
		t.Fatal(joined)
	}
	files := strings.Join(nodeWipeFiles(), "\n")
	for _, path := range []string{"/etc/sysctl.d/99-apadana-node.conf", nodeStrokePath, configPath} {
		if !strings.Contains(files, path) {
			t.Fatalf("missing %s", path)
		}
	}
	if strings.Contains(files, "/etc/ipsec.conf") || strings.Contains(files, "/etc/ipsec.secrets") || strings.Contains(files, "/etc/ppp/chap-secrets") {
		t.Fatal(files)
	}
}

func TestServerCertificateNameIsNotTheAuthority(t *testing.T) {
	if serverCommonName == "" || serverCommonName == "apadana-node" {
		t.Fatal("server certificate repeats the authority name")
	}
	ca, key := testCA(t)
	certPEM, _, err := issueClientPair(ca, key, "alice")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if sameRawSubject(cert, ca) || cert.Subject.CommonName == ca.Subject.CommonName {
		t.Fatal("client certificate repeats the authority name")
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		t.Fatal("client certificate looks like an authority")
	}
}

func TestClientCertificateNearExpiryIsReplaced(t *testing.T) {
	ca, key := testCA(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "alice"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &clientKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if clientCertUsable(ca, certPEM, keyPEM, "alice") {
		t.Fatal("a certificate inside the renewal window stayed in use")
	}
}

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "apadana-node"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestOpenVPNServerTellsUDPClientsToReconnectWhenItStops(t *testing.T) {
	if !strings.Contains(openVPNServerConfig(1194, "udp", "/d"), "explicit-exit-notify 1\n") {
		t.Fatal("udp server does not notify clients on restart")
	}
	if strings.Contains(openVPNServerConfig(1194, "tcp-server", "/d"), "explicit-exit-notify") {
		t.Fatal("tcp server must not carry explicit-exit-notify")
	}
}
