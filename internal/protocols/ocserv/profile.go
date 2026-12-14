package ocserv

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
)

const passwordFileName = "auth.txt"

type Profile struct {
	config   []byte
	password []byte
}

func (Profile) String() string                 { return redacted }
func (Profile) GoString() string               { return redacted }
func (Profile) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

func (p Profile) Config() []byte { return append([]byte(nil), p.config...) }

func (p Profile) Password() []byte { return append([]byte(nil), p.password...) }

func ClientFile(key [32]byte, m Material, sealed Sealed, host string, port int) (Profile, error) {
	defer clear(key[:])
	if !validMaterial(m) || !validEndpoint(host, port) {
		return Profile{}, ErrInvalid
	}
	plain, err := OpenPassword(key, m, sealed)
	if err != nil {
		return Profile{}, ErrInvalid
	}
	defer clear(plain)
	var body bytes.Buffer
	fmt.Fprintf(&body, "host %s\nport %d\nusername %s\npassword-file %s\n", host, port, m.ResourceID, passwordFileName)
	config := append([]byte(nil), body.Bytes()...)
	secret := append(append([]byte(m.ResourceID), '\n'), plain...)
	secret = append(secret, '\n')
	if bytes.Contains(config, plain) || bytes.Contains(config, []byte("/var/lib/apadana")) || !bytes.Contains(config, []byte("password-file "+passwordFileName+"\n")) || bytes.Count(secret, plain) != 1 {
		clear(config)
		clear(secret)
		return Profile{}, ErrInvalid
	}
	return Profile{config: config, password: secret}, nil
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
