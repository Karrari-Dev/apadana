package l2tp

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const hostPSKLength = 32

func HostPSKAccepted(plain []byte) bool {
	if len(plain) < 4 || len(plain) > 128 {
		return false
	}
	return !bytes.ContainsAny(plain, "\"\\\n\r\x00")
}

func IPsecConfig() []byte {
	return []byte("config setup\n\tuniqueids=never\n\nconn %default\n\tikelifetime=8h\n\tkeylife=1h\n\trekey=no\n\tkeyingtries=3\n\tkeyexchange=ikev1\n\tauthby=secret\n\tdpddelay=30s\n\tdpdtimeout=120s\n\tdpdaction=clear\n\nconn L2TP-PSK-NAT\n\trightsubnet=vhost:%priv\n\talso=L2TP-PSK-noNAT\n\nconn L2TP-PSK-noNAT\n\tauthby=secret\n\tpfs=no\n\tauto=add\n\tkeyingtries=3\n\trekey=no\n\tikelifetime=8h\n\tkeylife=1h\n\ttype=transport\n\tleft=%any\n\tleftprotoport=17/1701\n\tright=%any\n\trightprotoport=17/%any\n\tforceencaps=yes\n\tike=aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,3des-sha1-modp2048,3des-sha1-modp1024!\n\tesp=aes256-sha256,aes256-sha1,aes128-sha1,3des-sha1!\n")
}

func IPsecDaemonConfig() []byte {
	return []byte("stroke {\n\tsecrets_file = /var/lib/apadana/l2tp/ipsec.secrets\n}\n")
}

func IPsecAppArmorAllow() []byte {
	return []byte("/var/lib/apadana/l2tp/ipsec.secrets r,\n")
}

func IPsecSecrets(psk []byte) ([]byte, error) {
	if !HostPSKAccepted(psk) {
		return nil, ErrInvalid
	}
	out := make([]byte, 0, len(psk)+8)
	out = append(out, ": PSK \""...)
	out = append(out, psk...)
	out = append(out, '"', '\n')
	return out, nil
}

func IPsecConfigAccepted(body []byte) bool {
	return bytes.Equal(body, IPsecConfig()) && !bytes.Contains(body, []byte("443")) && !bytes.Contains(body, []byte("/etc/ipsec"))
}

func HostPSK(dir string) ([]byte, error) {
	if !hostDir(dir) {
		return nil, ErrInvalid
	}
	body, err := os.ReadFile(filepath.Join(dir, "ipsec.psk"))
	if err != nil || !HostPSKAccepted(body) {
		return nil, ErrInvalid
	}
	return append([]byte(nil), body...), nil
}

func hostDir(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") {
		return false
	}
	clean := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	return clean == ProductDirectory
}

func newHostPSK(entropy io.Reader) ([]byte, error) {
	out := make([]byte, hostPSKLength)
	var draw [1]byte
	limit := 256 - (256 % len(passwordAlphabet))
	attempts := 0
	for i := 0; i < hostPSKLength; {
		attempts++
		if attempts > hostPSKLength*8 {
			clear(out)
			return nil, ErrInvalid
		}
		if _, err := io.ReadFull(entropy, draw[:]); err != nil {
			clear(out)
			return nil, ErrInvalid
		}
		if int(draw[0]) >= limit {
			continue
		}
		out[i] = passwordAlphabet[int(draw[0])%len(passwordAlphabet)]
		i++
	}
	return out, nil
}
