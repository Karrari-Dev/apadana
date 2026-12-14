package wgipc

import (
	"strings"
	"testing"

	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/ocserv"
	"apadana.local/apadana/internal/protocols/openvpn"
)

func trustPasswordCorpus() []string {
	return []string{
		"plainPass9", "with space", "hash#tag", `quo"te`, "it's mine", `back\slash`, "semi;colon", "star*", "@leading",
		"\u067e\u0633\u0648\u0631\u062f\u06f1\u06f2\u06f3", strings.Repeat("\u0628", 256), strings.Repeat("x", 256), "abcd",
		"abc", strings.Repeat("x", 257), "line\nbreak", "car\rriage", "tab\there", "\xff\xfe\xfd\xfc", "",
	}
}

func TestTrustAcceptsExactlyWhatTheProtocolAccepts(t *testing.T) {
	for _, text := range trustPasswordCorpus() {
		l2 := L2TPTrust{Logins: []L2TPLogin{{Name: "alice", Password: []byte(text)}}}
		if got, want := validL2TPTrust(&l2) == nil, l2tp.PasswordAccepted([]byte(text)); got != want {
			t.Errorf("l2tp %q: trust %v, protocol %v", text, got, want)
		}
		oc := OcservTrust{Logins: []OcservLogin{{Name: "alice", Password: []byte(text)}}}
		if got, want := validOcservTrust(&oc) == nil, ocserv.PasswordAccepted([]byte(text)); got != want {
			t.Errorf("ocserv %q: trust %v, protocol %v", text, got, want)
		}
		ov := openVPNTrustFixture(OpenVPNLogin{Name: "11111111-1111-4111-8111-000000000001", Username: "alice", Password: []byte(text), Serial: "12"})
		if got, want := validOpenVPNTrust(&ov) == nil, openvpn.PasswordAccepted([]byte(text)); got != want {
			t.Errorf("openvpn %q: trust %v, protocol %v", text, got, want)
		}
	}
}

func openVPNTrustFixture(logins ...OpenVPNLogin) OpenVPNTrust {
	return OpenVPNTrust{CA: []byte(strings.Repeat("c", 64)), Certificate: []byte(strings.Repeat("d", 64)), Key: []byte(strings.Repeat("k", 32)), Logins: logins}
}
