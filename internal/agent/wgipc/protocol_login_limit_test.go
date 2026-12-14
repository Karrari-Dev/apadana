package wgipc

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/command"
)

func TestGroupedProtocolLoginsFitOneFrame(t *testing.T) {
	password := bytes.Repeat([]byte("A"), 20)
	defer clear(password)
	openVPN := OpenVPNTrust{
		CA: bytes.Repeat([]byte{1}, 4096), Certificate: bytes.Repeat([]byte{2}, 4096), Key: bytes.Repeat([]byte{3}, 512),
		Logins: make([]OpenVPNLogin, command.MaxProtocolLogins),
	}
	ocserv := OcservTrust{Host: longProtocolHost(), Logins: make([]OcservLogin, command.MaxProtocolLogins)}
	l2tp := L2TPTrust{Logins: make([]L2TPLogin, command.MaxProtocolLogins)}
	for i := 0; i < command.MaxProtocolLogins; i++ {
		name := fmt.Sprintf("11111111-1111-4111-8111-%012d", i+1)
		login := fmt.Sprintf("u%05d%s", i, strings.Repeat("a", 90))
		openVPN.Logins[i] = OpenVPNLogin{Name: name, Username: login, Password: append([]byte(nil), password...)}
		ocserv.Logins[i] = OcservLogin{Name: login, Password: append([]byte(nil), password...)}
		l2tp.Logins[i] = L2TPLogin{Name: login, Password: append([]byte(nil), password...)}
	}
	defer openVPN.Clear()
	defer ocserv.Clear()
	defer l2tp.Clear()
	if validOpenVPNTrust(&openVPN) != nil || validOcservTrust(&ocserv) != nil || validL2TPTrust(&l2tp) != nil {
		t.Fatal("a full protocol reload was rejected")
	}
	id := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	nonce := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	for _, item := range []frame{
		{Version: 2, Kind: "openvpn_trust", ID: id, Nonce: nonce, OpenVPNTrust: &openVPN},
		{Version: 2, Kind: "ocserv_trust", ID: id, Nonce: nonce, OcservTrust: &ocserv},
		{Version: 2, Kind: "l2tp_trust", ID: id, Nonce: nonce, L2TPTrust: &l2tp},
	} {
		raw, err := encode(item)
		if err != nil || len(raw) == 0 || len(raw) > maxFrame || bytes.Contains(raw, password) {
			t.Fatal("a full protocol reload did not fit")
		}
		clear(raw)
	}
	extra := fmt.Sprintf("11111111-1111-4111-8111-%012d", command.MaxProtocolLogins+1)
	extraName := fmt.Sprintf("u%03d%s", command.MaxProtocolLogins, strings.Repeat("b", 92))
	openVPN.Logins = append(openVPN.Logins, OpenVPNLogin{Name: extra, Username: extraName, Password: append([]byte(nil), password...)})
	ocserv.Logins = append(ocserv.Logins, OcservLogin{Name: extraName, Password: append([]byte(nil), password...)})
	l2tp.Logins = append(l2tp.Logins, L2TPLogin{Name: extraName, Password: append([]byte(nil), password...)})
	if validOpenVPNTrust(&openVPN) == nil || validOcservTrust(&ocserv) == nil || validL2TPTrust(&l2tp) == nil {
		t.Fatal("a protocol reload past the limit was accepted")
	}
}

func longProtocolHost() string {
	label := strings.Repeat("a", 63)
	tail := strings.Repeat("b", 61)
	return label + "." + label + "." + label + "." + tail
}
