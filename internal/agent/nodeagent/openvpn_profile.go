package nodeagent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/vpnpool"
	"apadana.local/apadana/internal/platform/atomicfile"
	"apadana.local/apadana/internal/protocols/openvpn"
)

const serverCommonName = "apadana-node-server"

func openVPNClientFile(proto, address string, port int, caPEM, certPEM, keyPEM string) (string, error) {
	body, err := openvpn.ManagedClientProfile(proto, strings.TrimSpace(address), port, []byte(caPEM), []byte(certPEM), []byte(keyPEM))
	if err != nil {
		return "", errString("node certificate or endpoint invalid")
	}
	defer clear(body)
	return string(body), nil
}

func openVPNServerConfig(port int, proto, dir string) string {
	body := fmt.Sprintf("local 0.0.0.0\nport %d\nproto %s\ndev apnodeov0\ndev-type tun\ntopology subnet\nserver %s %s\nmax-clients %d\nca %s\ncert %s\nkey %s\ndh none\necdh-curve prime256v1\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\ntls-version-min 1.2\n"+openvpn.ManagedSessionTimers+"persist-key\npersist-tun\nreneg-sec 0\nverb 1\nscript-security 2\ntmp-dir %s\nauth-user-pass-verify %s via-file\nclient-connect %s\nclient-disconnect %s\nverify-client-cert require\nremote-cert-tls client\nusername-as-common-name\nduplicate-cn\npush \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS 1.1.1.1\"\npush \"dhcp-option DNS 9.9.9.9\"\npush \"block-ipv6\"\ntun-mtu 1400\nmssfix 1360\nmanagement %s unix\nstatus %s 10\nstatus-version 2\n",
		port, proto, vpnpool.Network(vpnpool.NodeOpenVPN), vpnpool.Mask(vpnpool.NodeOpenVPN), vpnpool.MaxClients,
		filepath.Join(dir, "ca.crt"), filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"),
		dir, filepath.Join(dir, "auth.sh"), filepath.Join(dir, "connect.sh"), filepath.Join(dir, "disconnect.sh"), filepath.Join(dir, "mgmt"), filepath.Join(dir, "status.log"))
	if proto == "udp" {
		body += "explicit-exit-notify 1\n"
	}
	return body
}

func openVPNTCPServerConfig(port int, dir string) string {
	return fmt.Sprintf("local 0.0.0.0\nport %d\nproto tcp-server\ndev apnodeov1\ndev-type tun\ntopology subnet\nserver %s %s\nmax-clients %d\nca %s\ncert %s\nkey %s\ndh none\necdh-curve prime256v1\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\ntls-version-min 1.2\n"+openvpn.ManagedSessionTimers+"persist-key\npersist-tun\nreneg-sec 0\nverb 1\nscript-security 2\ntmp-dir %s\nauth-user-pass-verify %s via-file\nclient-connect %s\nclient-disconnect %s\nverify-client-cert require\nremote-cert-tls client\nusername-as-common-name\nduplicate-cn\npush \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS 1.1.1.1\"\npush \"dhcp-option DNS 9.9.9.9\"\npush \"block-ipv6\"\ntun-mtu 1400\nmssfix 1360\nmanagement %s unix\nstatus %s 10\nstatus-version 2\n",
		port, vpnpool.Network(vpnpool.NodeOpenVPNTCP), vpnpool.Mask(vpnpool.NodeOpenVPNTCP), vpnpool.MaxClients,
		filepath.Join(dir, "ca.crt"), filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"),
		dir, filepath.Join(dir, "auth.sh"), filepath.Join(dir, "connect.sh"), filepath.Join(dir, "disconnect.sh"), filepath.Join(dir, "mgmt-tcp"), filepath.Join(dir, "status-tcp.log"))
}

func anyConnectClientFile(address string, port int, username string) string {
	return fmt.Sprintf("host %s\nport %d\nusername %s\npassword-file auth.txt\n", address, port, username)
}

func l2tpClientFile(address, username string) string {
	return fmt.Sprintf("server %s\nusername %s\n", address, username)
}

func publishClientFiles(address string) bool {
	return strings.TrimSpace(address) != ""
}

func issueClientPair(ca *x509.Certificate, caKey *ecdsa.PrivateKey, username string) ([]byte, []byte, error) {
	if ca == nil || caKey == nil || username == "" || strings.ContainsAny(username, " \t\r\n:/") {
		return nil, nil, errString("node certificate failed")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: username},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(730 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func sameRawSubject(left, right *x509.Certificate) bool {
	if left == nil || right == nil {
		return false
	}
	return bytes.Equal(left.RawSubject, right.RawSubject)
}

func writeClientSerial(path string, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errString("node certificate failed")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.SerialNumber == nil {
		return errString("node certificate failed")
	}
	return writeChanged(path, []byte(cert.SerialNumber.String()+"\n"), 0600)
}

func clientCertUsable(ca *x509.Certificate, certPEM, keyPEM []byte, username string) bool {
	if ca == nil || username == "" {
		return false
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.Subject.CommonName != username || cert.IsCA || cert.CheckSignatureFrom(ca) != nil {
		return false
	}
	clientAuth := false
	for _, use := range cert.ExtKeyUsage {
		if use == x509.ExtKeyUsageClientAuth {
			clientAuth = true
		}
	}
	if !clientAuth || !cert.NotAfter.After(time.Now().Add(90*24*time.Hour)) {
		return false
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return false
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return false
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return false
	}
	return true
}

func writeChanged(path string, body []byte, mode os.FileMode) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, body) {
		return nil
	}
	return atomicfile.Write(path, body, mode)
}
