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
	config, err := ManagedClientProfile("udp", host, port, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.CA.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Client.Raw}), keyPEM)
	if err != nil || !passwordAccepted(pass) {
		clear(config)
		return Profile{}, ErrInvalid
	}
	secret := append(append([]byte(loginName), '\n'), pass...)
	secret = append(secret, '\n')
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
