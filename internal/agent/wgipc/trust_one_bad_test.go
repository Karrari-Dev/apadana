package wgipc

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/command"
)

func TestOneUnusableLoginDoesNotBlockTheOthers(t *testing.T) {
	bad := []byte("bad\npassword")
	l2 := L2TPTrust{Logins: keepL2TPLogins([]L2TPLogin{
		{Name: "alice", Password: []byte("with space")}, {Name: "bob", Password: bad}, {Name: "alice", Password: []byte("second")}, {Name: "carol", Password: []byte(`quo"te#`)},
	})}
	if validL2TPTrust(&l2) != nil || len(l2.Logins) != 2 || l2.Logins[0].Name != "alice" || l2.Logins[1].Name != "carol" {
		t.Fatalf("l2tp set after one bad login: %d logins", len(l2.Logins))
	}
	if !bytes.Equal(bad, make([]byte, len(bad))) {
		t.Fatal("the dropped password was not wiped")
	}
	oc := OcservTrust{Logins: keepOcservLogins([]OcservLogin{
		{Name: "alice", Password: []byte("with space")}, {Name: "bob", Password: []byte("x\ry")}, {Name: "carol", Password: []byte("it's ok")},
	})}
	if validOcservTrust(&oc) != nil || len(oc.Logins) != 2 {
		t.Fatalf("ocserv set after one bad login: %d logins", len(oc.Logins))
	}
	ov := openVPNTrustFixture(keepOpenVPNLogins([]OpenVPNLogin{
		{Name: "11111111-1111-4111-8111-000000000001", Username: "alice", Password: []byte("with space")},
		{Name: "11111111-1111-4111-8111-000000000002", Username: "bob", Password: []byte("abc")},
		{Name: "11111111-1111-4111-8111-000000000003", Username: "alice", Password: []byte("dup user")},
		{Name: "11111111-1111-4111-8111-000000000004", Username: "carol", Password: []byte("hash#tag")},
	})...)
	if validOpenVPNTrust(&ov) != nil || len(ov.Logins) != 2 || ov.Logins[1].Username != "carol" {
		t.Fatalf("openvpn set after one bad login: %d logins", len(ov.Logins))
	}
}

func TestFullL2TPSetWithLongestPasswordsFitsOneFrame(t *testing.T) {
	password := []byte(strings.Repeat("\U0001F600", 256))
	trust := L2TPTrust{Logins: make([]L2TPLogin, command.MaxProtocolLogins)}
	for i := range trust.Logins {
		trust.Logins[i] = L2TPLogin{Name: "u" + strings.Repeat("a", 6) + strconv.Itoa(i), Password: password}
	}
	if validL2TPTrust(&trust) != nil {
		t.Fatal("a full set of longest passwords was rejected")
	}
	raw, err := encode(frame{Version: 2, Kind: "l2tp_trust", ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Nonce: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", L2TPTrust: &trust})
	if err != nil || len(raw) > maxFrame {
		t.Fatalf("full set did not fit: %d bytes, %v", len(raw), err)
	}
}
