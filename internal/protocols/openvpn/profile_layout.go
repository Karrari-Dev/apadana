package openvpn

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
)

func clientHeader(proto, host string, port int) string {
	extra := ""
	if proto == "udp" {
		extra = "explicit-exit-notify 1\n"
	}
	return fmt.Sprintf("client\ndev tun\nproto %s\n%sremote %s %d\nnobind\nremote-cert-tls server\ndata-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\ntls-version-min 1.2\nauth-user-pass\ntun-mtu 1400\nmssfix 1360\nignore-unknown-option block-ipv6\nblock-ipv6\npull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\nverb 3\n", proto, extra, host, port)
}

func managedProfileHost(host string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if validEndpoint(host, port) {
		return true
	}
	return strings.Contains(host, ":") && net.ParseIP(host) != nil
}

func profileBlock(body []byte) *pem.Block {
	body = bytes.TrimSpace(body)
	if len(body) > 8192 || !bytes.HasPrefix(body, []byte("-----BEGIN ")) {
		return nil
	}
	p, rest := pem.Decode(body)
	if p == nil || len(bytes.TrimSpace(rest)) != 0 || len(p.Headers) != 0 || !bytes.Equal(bytes.TrimSpace(pem.EncodeToMemory(p)), body) {
		return nil
	}
	return p
}

func ManagedClientProfile(proto, host string, port int, caBytes, certBytes, keyBytes []byte) ([]byte, error) {
	if (proto != "tcp" && proto != "udp") || !managedProfileHost(host, port) {
		return nil, ErrInvalid
	}
	caPEM, certPEM, keyPEM := profileBlock(caBytes), profileBlock(certBytes), profileBlock(keyBytes)
	if caPEM == nil || certPEM == nil || keyPEM == nil || caPEM.Type != "CERTIFICATE" || certPEM.Type != "CERTIFICATE" {
		return nil, ErrInvalid
	}
	ca, err := x509.ParseCertificate(caPEM.Bytes)
	if err != nil || !ca.IsCA {
		return nil, ErrInvalid
	}
	cert, err := x509.ParseCertificate(certPEM.Bytes)
	if err != nil || cert.IsCA || cert.CheckSignatureFrom(ca) != nil || !hasUse(cert, x509.ExtKeyUsageClientAuth) {
		return nil, ErrInvalid
	}
	var key any
	switch keyPEM.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(keyPEM.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(keyPEM.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(keyPEM.Bytes)
	default:
		return nil, ErrInvalid
	}
	signer, ok := key.(crypto.Signer)
	if err != nil || !ok {
		return nil, ErrInvalid
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, cert.RawSubjectPublicKeyInfo) {
		return nil, ErrInvalid
	}
	var body bytes.Buffer
	body.WriteString(clientHeader(proto, host, port))
	writePEM(&body, "ca", "CERTIFICATE", ca.Raw)
	writePEM(&body, "cert", "CERTIFICATE", cert.Raw)
	body.WriteString("<key>\n")
	body.Write(pem.EncodeToMemory(keyPEM))
	body.WriteString("</key>\n")
	return body.Bytes(), nil
}
