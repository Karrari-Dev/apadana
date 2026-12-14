package openvpn

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

type Profile struct {
	config   []byte
	password []byte
}

func (Profile) String() string                 { return redacted }
func (Profile) GoString() string               { return redacted }
func (Profile) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

func (p Profile) Config() []byte { return append([]byte(nil), p.config...) }

func (p Profile) Password() []byte { return append([]byte(nil), p.password...) }

func ClientFile(key [32]byte, m Material, certificate, password Sealed, host string, port int) (Profile, error) {
	defer clear(key[:])
	if !validMaterial(m) || !validEndpoint(host, port) || zeroBytes(key[:]) {
		return Profile{}, ErrInvalid
	}
	cert, err := OpenCertificate(key, m, certificate)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	pass, err := OpenPassword(key, m, password)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	defer clear(pass)
	return renderProfile(cert, pass, m.ResourceID, m.ResourceID, host, port)
}

func ClientFileNamed(key [32]byte, m Material, certificate, password Sealed, host string, port int, loginName string) (Profile, error) {
	defer clear(key[:])
	if !validMaterial(m) || !validEndpoint(host, port) || zeroBytes(key[:]) || !command.ValidLoginName(loginName) {
		return Profile{}, ErrInvalid
	}
	cert, err := OpenCertificate(key, m, certificate)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	pass, err := OpenPassword(key, m, password)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	defer clear(pass)
	return renderProfile(cert, pass, m.ResourceID, loginName, host, port)
}

func renderProfile(cert Certificate, pass []byte, resourceID, loginName, host string, port int) (Profile, error) {
	if cert.CA == nil || cert.Client == nil || cert.Key == nil || cert.Client.Subject.CommonName != resourceID || cert.Client.IsCA || cert.Client.CheckSignatureFrom(cert.CA) != nil {
		return Profile{}, ErrInvalid
	}
	keyPEM, err := pemKey(cert.Key)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	defer clear(keyPEM)
	var body bytes.Buffer
	fmt.Fprintf(&body, "client\ndev tun\nproto udp\nexplicit-exit-notify 1\nremote %s %d\nnobind\nremote-cert-tls server\ndata-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\ntls-version-min 1.2\nauth-user-pass\ntun-mtu 1400\nmssfix 1360\nignore-unknown-option block-ipv6\nblock-ipv6\npull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\nverb 3\n", host, port)
	writePEM(&body, "ca", "CERTIFICATE", cert.CA.Raw)
	writePEM(&body, "cert", "CERTIFICATE", cert.Client.Raw)
	body.WriteString("<key>\n")
	body.Write(keyPEM)
	body.WriteString("</key>\n")
	config := append([]byte(nil), body.Bytes()...)
	secret := append(append([]byte(loginName), '\n'), pass...)
	secret = append(secret, '\n')
	header := config
	if cut := bytes.Index(config, []byte("<ca>\n")); cut >= 0 {
		header = config[:cut]
	}
	if bytes.Contains(header, pass) || bytes.Contains(config, []byte("/var/lib/apadana")) || bytes.Contains(config, []byte("auth-user-pass ")) || !bytes.Contains(config, []byte("auth-user-pass\n")) || !bytes.Contains(config, []byte("tun-mtu 1400\n")) || !bytes.Contains(config, []byte("mssfix 1360\n")) {
		clear(config)
		clear(secret)
		return Profile{}, ErrInvalid
	}
	return Profile{config: config, password: secret}, nil
}

func writePEM(body *bytes.Buffer, tag, kind string, der []byte) {
	body.WriteString("<" + tag + ">\n")
	body.Write(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	body.WriteString("</" + tag + ">\n")
}

func validEndpoint(host string, port int) bool {
	if port < 1 || port > 65535 || len(host) < 1 || len(host) > 253 || strings.ContainsAny(host, " \t\r\n#\"'\\/%") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil && ip.String() == host
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
