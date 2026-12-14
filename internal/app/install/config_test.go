package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

func syntheticRequest() Request {
	return Request{OperationID: "07e20bd1-34c4-4782-b141-90363f767ec7", Origin: "https://panel.example.test:8443", ListenAddress: netip.MustParseAddrPort("0.0.0.0:8443"), SetupTokenHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", TLSCertificateFile: "/root/tls.pem", TLSPrivateKeyFile: "/root/tls.key", ReleaseProofFile: "/root/release.json", WireGuard: WireGuardSpec{Pool: netip.MustParsePrefix("10.52.0.0/24"), ServerAddress: netip.MustParseAddr("10.52.0.1"), ListenPort: 51900, Endpoint: "vpn.example.test:51900", DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, EgressInterface: "ens3", Routing: RoutingMasquerade}}
}
func TestInstallRequestValidAndDefensiveCopy(t *testing.T) {
	r := syntheticRequest()
	got, e := validateRequest(r)
	if e != nil {
		t.Fatal("valid request rejected")
	}
	r.WireGuard.DNS[0] = netip.MustParseAddr("8.8.8.8")
	if got.WireGuard.DNS[0].String() != "1.1.1.1" {
		t.Fatal("mutable input retained")
	}
	b, _ := json.Marshal(requestWire(got))
	if _, e = parseRequest(b); e != nil {
		t.Fatal("request schema roundtrip rejected")
	}
}
func TestInstallRequestRejectsUnsafeIntent(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Request)
	}{
		{"operation", func(r *Request) { r.OperationID = "not-uuid" }}, {"http", func(r *Request) { r.Origin = "http://panel.example.test" }}, {"origin-path", func(r *Request) { r.Origin += "/" }}, {"origin-credentials", func(r *Request) { r.Origin = "https://admin@panel.example.test" }}, {"origin-ambiguous-port", func(r *Request) { r.Origin = "https://panel.example.test:443" }}, {"bind-privileged", func(r *Request) { r.ListenAddress = netip.MustParseAddrPort("0.0.0.0:443") }}, {"relative-input", func(r *Request) { r.SetupTokenHash = "zz" }}, {"shared-input", func(r *Request) { r.TLSPrivateKeyFile = r.TLSCertificateFile }}, {"newline-path", func(r *Request) { r.ReleaseProofFile = "/root/a\n" }}, {"unclean-path", func(r *Request) { r.ReleaseProofFile = "/root/../release" }}, {"pool-network-host", func(r *Request) { r.WireGuard.Pool = netip.MustParsePrefix("10.52.0.1/24") }}, {"pool-too-wide", func(r *Request) { r.WireGuard.Pool = netip.MustParsePrefix("10.0.0.0/8") }}, {"pool-ipv6", func(r *Request) { r.WireGuard.Pool = netip.MustParsePrefix("fd00::/64") }}, {"server-network", func(r *Request) { r.WireGuard.ServerAddress = netip.MustParseAddr("10.52.0.0") }}, {"server-broadcast", func(r *Request) { r.WireGuard.ServerAddress = netip.MustParseAddr("10.52.0.255") }}, {"server-foreign", func(r *Request) { r.WireGuard.ServerAddress = netip.MustParseAddr("10.53.0.1") }}, {"server-loopback", func(r *Request) {
			r.WireGuard.Pool = netip.MustParsePrefix("127.0.0.0/24")
			r.WireGuard.ServerAddress = netip.MustParseAddr("127.0.0.1")
		}}, {"listen-zero", func(r *Request) { r.WireGuard.ListenPort = 0 }}, {"endpoint-injection", func(r *Request) { r.WireGuard.Endpoint = "vpn.example.test:51900\nPostUp=x" }}, {"dns-duplicate", func(r *Request) { r.WireGuard.DNS = append(r.WireGuard.DNS, r.WireGuard.DNS[0]) }}, {"egress-loopback", func(r *Request) { r.WireGuard.EgressInterface = "lo" }}, {"egress-option", func(r *Request) { r.WireGuard.EgressInterface = "-x" }}, {"routing-implicit", func(r *Request) { r.WireGuard.Routing = "" }}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := syntheticRequest()
			c.change(&r)
			if _, e := validateRequest(r); !errors.Is(e, ErrInvalid) {
				t.Fatal("unsafe request accepted")
			}
		})
	}
}
func TestInstallStrictJSONRejectsAmbiguity(t *testing.T) {
	base, _ := json.Marshal(requestWire(syntheticRequest()))
	for _, c := range []struct {
		name string
		b    []byte
	}{{"duplicate", bytes.Replace(base, []byte(`"operation_id":`), []byte(`"operation_id":"x","operation_id":`), 1)}, {"escaped-duplicate", bytes.Replace(base, []byte(`"operation_id":`), []byte(`"operation\u005fid":"x","operation_id":`), 1)}, {"unknown", append([]byte(`{"extra":1,`), base[1:]...)}, {"null-required", bytes.Replace(base, []byte(`"dns":["1.1.1.1"]`), []byte(`"dns":null`), 1)}, {"nested-duplicate", bytes.Replace(base, []byte(`"listen_port":`), []byte(`"listen_port":1,"listen_port":`), 1)}, {"trailing", append(base, []byte(`{}`)...)}, {"oversize", bytes.Repeat([]byte(" "), maxInputBytes+1)}} {
		t.Run(c.name, func(t *testing.T) {
			if _, e := parseRequest(c.b); e == nil {
				t.Fatal("ambiguous request accepted")
			}
		})
	}
}
func TestInstallNoSensitiveFormatting(t *testing.T) {
	for _, v := range []any{syntheticRequest(), Plan{}, Result{State: "sensitive"}, material{}, adminInput{Username: "sensitive", Password: "sensitive"}, releaseInput{SHA256: "sensitive"}, ownership{}, signedOwnership{Body: "sensitive"}, inputs{admin: adminInput{Password: "sensitive"}}, inputFile{data: []byte("sensitive")}, managedFile{data: []byte("sensitive")}, []managedFile{{data: []byte("sensitive")}}, apiDisk{apiAlias: apiAlias{SecretKeyringFile: "sensitive"}}} {
		for _, pattern := range []string{"%v", "%+v", "%#v"} {
			if bytes.Contains([]byte(fmt.Sprintf(pattern, v)), []byte("sensitive")) {
				t.Fatal("sensitive formatting")
			}
		}
	}
}
func TestInstallFreshAdminPolicyPreservesBytes(t *testing.T) {
	for _, c := range []struct {
		name, username, password string
		ok                       bool
	}{{"valid", "admin_1", "Synthetic Password 7", true}, {"unicode", "admin_1", "رمزخصوصیسخت۱۲۳۴۵", true}, {"short", "admin", "small1", false}, {"no-number", "admin", "SyntheticPassword", false}, {"no-letter", "admin", "12345678901234", false}, {"bad-username", "_admin", "Synthetic Password 7", false}} {
		t.Run(c.name, func(t *testing.T) {
			raw, _ := json.Marshal(adminInput{c.username, c.password})
			a, e := parseAdmin(raw)
			if (e == nil) != c.ok {
				t.Fatal("admin policy mismatch")
			}
			if c.ok && (a.Username != c.username || a.Password != c.password) {
				t.Fatal("input normalized")
			}
		})
	}
}
