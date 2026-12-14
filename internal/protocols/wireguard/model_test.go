package wireguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/command"
)

const interfaceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const secretID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

func publicKey() string {
	key := [32]byte{9}
	return base64.StdEncoding.EncodeToString(key[:])
}

func payload() map[string]any {
	return map[string]any{
		"kind": "wireguard.peer.v1", "interface_id": interfaceID,
		"public_key": publicKey(), "address_ipv4": "10.41.0.2/32", "credential_revision": int64(1),
		"preshared_key_ref": map[string]any{"id": secretID, "version": int64(1)},
	}
}

func modelCommand(t *testing.T, p map[string]any) command.Command {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return command.Command{
		ID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", Generation: 1, Revision: 2,
		Operation: "ensure", Payload: body,
	}
}

func rejectCommand(t *testing.T, c command.Command) {
	t.Helper()
	got, err := DecodePeerCommand(c)
	if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(got, DecodedCommand{}) {
		t.Fatalf("invalid command returned metadata or wrong error: %v", err)
	}
}

func TestDecodeEnsureReturnsTypedCanonicalEnvelope(t *testing.T) {
	c := modelCommand(t, payload())
	c.Payload = []byte(` { "public_key":"` + publicKey() + `", "kind":"wireguard.peer.v1", "interface_id":"` + interfaceID + `", "credential_revision":1, "address_ipv4":"10.41.0.2/32", "preshared_key_ref":{"version":1,"id":"` + secretID + `"}} `)
	got, err := DecodePeerCommand(c)
	if err != nil {
		t.Fatal(err)
	}
	wantPayload := `{"address_ipv4":"10.41.0.2/32","credential_revision":1,"interface_id":"` + interfaceID + `","kind":"wireguard.peer.v1","preshared_key_ref":{"id":"` + secretID + `","version":1},"public_key":"` + publicKey() + `"}`
	if string(got.Envelope.Payload) != wantPayload {
		t.Fatal("unexpected canonical payload")
	}
	expected := c
	expected.Payload = []byte(wantPayload)
	wire, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Envelope, expected) || got.Digest != sha256.Sum256(wire) {
		t.Fatal("envelope identity or digest changed")
	}
	if got.Peer.InterfaceID != interfaceID || got.Peer.PublicKey != ([32]byte{9}) || got.Peer.AddressIPv4 != netip.MustParsePrefix("10.41.0.2/32") || got.Peer.CredentialRevision != 1 || got.Peer.PresharedKeyRef == nil || *got.Peer.PresharedKeyRef != (SecretRef{ID: secretID, Version: 1}) {
		t.Fatal("typed peer metadata mismatch")
	}
	again, err := DecodePeerCommand(got.Envelope)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatal("decode is not idempotent")
	}
}

func TestDecodeRemoveHasNoSecretReference(t *testing.T) {
	p := payload()
	delete(p, "preshared_key_ref")
	c := modelCommand(t, p)
	c.Operation = "remove"
	got, err := DecodePeerCommand(c)
	if err != nil || got.Peer.PresharedKeyRef != nil || got.Envelope.Operation != "remove" {
		t.Fatalf("remove failed: %v", err)
	}
	for _, ref := range []any{nil, map[string]any{}, map[string]any{"id": secretID, "version": 1}, "untrusted"} {
		p["preshared_key_ref"] = ref
		c := modelCommand(t, p)
		c.Operation = "remove"
		rejectCommand(t, c)
	}
}

func TestDecodeRequiredAndUnknownFields(t *testing.T) {
	for _, name := range []string{"kind", "interface_id", "public_key", "address_ipv4", "credential_revision", "preshared_key_ref"} {
		t.Run("missing_"+name, func(t *testing.T) {
			p := payload()
			delete(p, name)
			rejectCommand(t, modelCommand(t, p))
		})
		t.Run("case_"+name, func(t *testing.T) {
			p := payload()
			p[strings.ToUpper(name)] = p[name]
			delete(p, name)
			rejectCommand(t, modelCommand(t, p))
		})
	}
	for _, name := range []string{"private_key", "endpoint", "interface", "namespace", "path", "operation", "node_id"} {
		t.Run("unknown_"+name, func(t *testing.T) {
			p := payload()
			p[name] = "fixture-sensitive-text"
			rejectCommand(t, modelCommand(t, p))
		})
	}
}

func TestDecodeStrictKindAndInterface(t *testing.T) {
	for name, value := range map[string]any{
		"kind_case": "Wireguard.peer.v1", "kind_future": "wireguard.peer.v2", "kind_null": nil,
		"kind_number": 1, "interface_zero": "00000000-0000-0000-0000-000000000000",
		"interface_upper": strings.ToUpper(interfaceID), "interface_name": "wg0", "interface_path": "/etc/wireguard/wg0.conf",
		"interface_null": nil, "interface_object": map[string]any{},
	} {
		t.Run(name, func(t *testing.T) {
			p := payload()
			field := "interface_id"
			if strings.HasPrefix(name, "kind_") {
				field = "kind"
			}
			p[field] = value
			rejectCommand(t, modelCommand(t, p))
		})
	}
}

func TestDecodePublicKeyBoundary(t *testing.T) {
	for name, value := range map[string]any{
		"empty": "", "zero": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"short": base64.StdEncoding.EncodeToString(make([]byte, 31)), "long": base64.StdEncoding.EncodeToString(make([]byte, 33)),
		"whitespace": " " + publicKey(), "newline": publicKey() + "\n", "unpadded": strings.TrimRight(publicKey(), "="),
		"bad_padding_bits": publicKey()[:42] + "B=", "url_alphabet": base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{255}, 32)),
		"invalid": strings.Repeat("!", 44), "null": nil, "array": []int{9},
	} {
		t.Run(name, func(t *testing.T) {
			p := payload()
			p["public_key"] = value
			rejectCommand(t, modelCommand(t, p))
		})
	}
	for _, key := range [][]byte{bytes.Repeat([]byte{255}, 32), append(make([]byte, 31), 1)} {
		p := payload()
		p["public_key"] = base64.StdEncoding.EncodeToString(key)
		if _, err := DecodePeerCommand(modelCommand(t, p)); err != nil {
			t.Fatalf("valid nonzero key rejected: %v", err)
		}
	}
}

func TestDecodeAddressCanonicalIPv4HostOnly(t *testing.T) {
	for _, address := range []string{"", "10.41.0.2", "10.41.0.2/24", "10.41.0.2/31", "0.0.0.0/0", "10.41.0.2/032", "010.41.0.2/32", "10.41.0.02/32", "10.41.0.2/32 ", "10.41.0.2/33", "::1/128", "::ffff:10.41.0.2/128", "10.41.0.2%zone/32"} {
		t.Run(address, func(t *testing.T) {
			p := payload()
			p["address_ipv4"] = address
			rejectCommand(t, modelCommand(t, p))
		})
	}
}

func TestDecodePositiveIntegersWithoutCoercion(t *testing.T) {
	for _, field := range []string{"credential_revision", "version"} {
		for _, number := range []string{"0", "-1", "1.0", "1e0", `"1"`, "null", "true", "[]", "{}", "9223372036854775808"} {
			t.Run(field+"_"+number, func(t *testing.T) {
				c := modelCommand(t, payload())
				c.Payload = bytes.Replace(c.Payload, []byte(`"`+field+`":1`), []byte(`"`+field+`":`+number), 1)
				rejectCommand(t, c)
			})
		}
	}
	p := payload()
	p["credential_revision"] = int64(math.MaxInt64)
	p["preshared_key_ref"] = map[string]any{"id": secretID, "version": int64(math.MaxInt64)}
	got, err := DecodePeerCommand(modelCommand(t, p))
	if err != nil || got.Peer.CredentialRevision != math.MaxInt64 || got.Peer.PresharedKeyRef.Version != math.MaxInt64 {
		t.Fatalf("maximum integer lost precision: %v", err)
	}
}

func TestDecodeStrictSecretReference(t *testing.T) {
	for name, ref := range map[string]any{
		"null": nil, "array": []string{}, "string": secretID, "missing_id": map[string]any{"version": 1},
		"missing_version": map[string]any{"id": secretID}, "unknown": map[string]any{"id": secretID, "version": 1, "key": "fixture-sensitive-text"},
		"case_id": map[string]any{"ID": secretID, "version": 1}, "case_version": map[string]any{"id": secretID, "Version": 1},
		"zero_id":      map[string]any{"id": "00000000-0000-0000-0000-000000000000", "version": 1},
		"uppercase_id": map[string]any{"id": strings.ToUpper(secretID), "version": 1},
		"file_path":    map[string]any{"id": "/root/private.key", "version": 1},
	} {
		t.Run(name, func(t *testing.T) {
			p := payload()
			p["preshared_key_ref"] = ref
			rejectCommand(t, modelCommand(t, p))
		})
	}
}

func TestDecodeRetainsCommandJSONProtections(t *testing.T) {
	base := modelCommand(t, payload())
	for name, body := range map[string][]byte{
		"duplicate":         bytes.Replace(base.Payload, []byte(`"kind":`), []byte(`"kind":"wireguard.peer.v1","kind":`), 1),
		"escaped_duplicate": bytes.Replace(base.Payload, []byte(`"kind":`), []byte(`"\u006bind":"wireguard.peer.v1","kind":`), 1),
		"nested_duplicate":  bytes.Replace(base.Payload, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"trailing":          append(bytes.Clone(base.Payload), []byte(` {}`)...),
		"invalid_utf8":      bytes.Replace(base.Payload, []byte("wireguard"), []byte{255}, 1),
		"lone_surrogate":    bytes.Replace(base.Payload, []byte("wireguard.peer.v1"), []byte(`\ud800`), 1),
		"too_deep":          []byte(`{"x":` + strings.Repeat(`[`, 32) + `0` + strings.Repeat(`]`, 32) + `}`),
		"too_large":         []byte(`{"x":"` + strings.Repeat("x", command.MaxPayloadBytes) + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			c.Payload = body
			rejectCommand(t, c)
		})
	}
}

func TestDecodeEnvelopeValidation(t *testing.T) {
	for _, field := range []string{"id", "node", "resource", "generation", "revision", "operation"} {
		t.Run(field, func(t *testing.T) {
			c := modelCommand(t, payload())
			switch field {
			case "id":
				c.ID = "invalid"
			case "node":
				c.NodeID = "00000000-0000-0000-0000-000000000000"
			case "resource":
				c.ResourceID = ""
			case "generation":
				c.Generation = 0
			case "revision":
				c.Revision = -1
			case "operation":
				c.Operation = "Ensure"
			}
			rejectCommand(t, c)
		})
	}
}

func TestDecodeNoAliasingOrSensitiveError(t *testing.T) {
	c := modelCommand(t, payload())
	before := bytes.Clone(c.Payload)
	a, err := DecodePeerCommand(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DecodePeerCommand(c)
	if err != nil {
		t.Fatal(err)
	}
	a.Envelope.Payload[0] = '!'
	a.Peer.PresharedKeyRef.ID = "changed"
	a.Digest[0] ^= 255
	if !bytes.Equal(c.Payload, before) || b.Envelope.Payload[0] != '{' || b.Peer.PresharedKeyRef.ID != secretID || a.Digest == b.Digest {
		t.Fatal("results share mutable memory")
	}
	c.Payload[0] = '!'
	if b.Envelope.Payload[0] != '{' {
		t.Fatal("input aliases decoded envelope")
	}
	p := payload()
	p["private_key"] = "fixture-sensitive-text"
	_, err = DecodePeerCommand(modelCommand(t, p))
	if err == nil || strings.Contains(err.Error(), "fixture-sensitive-text") || err.Error() != ErrInvalid.Error() {
		t.Fatal("parser error exposes untrusted content")
	}
}

func TestValidatePlacementBoundaries(t *testing.T) {
	cases := []struct {
		name, address, pool, server string
		valid                       bool
	}{
		{"ordinary", "10.41.0.2/32", "10.41.0.0/24", "10.41.0.1", true},
		{"private_172", "172.16.0.2/32", "172.16.0.0/24", "172.16.0.1", true},
		{"private_192", "192.168.0.2/32", "192.168.0.0/24", "192.168.0.1", true},
		{"documentation_192", "192.0.2.2/32", "192.0.2.0/24", "192.0.2.1", true},
		{"documentation_198", "198.51.100.2/32", "198.51.100.0/24", "198.51.100.1", true},
		{"documentation_203", "203.0.113.2/32", "203.0.113.0/24", "203.0.113.1", true},
		{"last_host", "10.41.0.254/32", "10.41.0.0/24", "10.41.0.1", true},
		{"outside", "10.42.0.2/32", "10.41.0.0/24", "10.41.0.1", false},
		{"server", "10.41.0.1/32", "10.41.0.0/24", "10.41.0.1", false},
		{"network", "10.41.0.0/32", "10.41.0.0/24", "10.41.0.1", false},
		{"broadcast", "10.41.0.255/32", "10.41.0.0/24", "10.41.0.1", false},
		{"supernet_host_not_broadcast", "10.41.0.255/32", "10.41.0.0/23", "10.41.0.1", true},
		{"supernet_broadcast", "10.41.1.255/32", "10.41.0.0/23", "10.41.0.1", false},
		{"p2p_low", "10.41.0.0/32", "10.41.0.0/31", "10.41.0.1", true},
		{"p2p_high", "10.41.0.1/32", "10.41.0.0/31", "10.41.0.0", true},
		{"documentation_p2p", "192.0.2.0/32", "192.0.2.0/31", "192.0.2.1", true},
		{"single_host", "10.41.0.2/32", "10.41.0.2/32", "10.41.0.2", false},
		{"zero_pool_host", "10.41.0.2/32", "0.0.0.0/0", "10.41.0.1", true},
		{"zero_pool_network", "0.0.0.0/32", "0.0.0.0/0", "10.41.0.1", false},
		{"zero_pool_broadcast", "255.255.255.255/32", "0.0.0.0/0", "10.41.0.1", false},
		{"noncanonical_pool", "10.41.0.2/32", "10.41.0.1/24", "10.41.0.1", false},
		{"server_outside", "10.41.0.2/32", "10.41.0.0/24", "10.42.0.1", false},
		{"server_network", "10.41.0.2/32", "10.41.0.0/24", "10.41.0.0", false},
		{"server_broadcast", "10.41.0.2/32", "10.41.0.0/24", "10.41.0.255", false},
		{"peer_subnet", "10.41.0.2/24", "10.41.0.0/24", "10.41.0.1", false},
		{"ipv6_peer", "fd00::2/128", "10.41.0.0/24", "10.41.0.1", false},
		{"ipv6_pool", "10.41.0.2/32", "fd00::/64", "10.41.0.1", false},
		{"mapped_server", "10.41.0.2/32", "10.41.0.0/24", "::ffff:10.41.0.1", false},
		{"zone_server", "10.41.0.2/32", "10.41.0.0/24", "fe80::1%eth0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer := PeerSpec{AddressIPv4: netip.MustParsePrefix(tc.address)}
			err := ValidatePlacement(peer, netip.MustParsePrefix(tc.pool), netip.MustParseAddr(tc.server))
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrPlacement) {
				t.Fatalf("placement accepted=%v want=%v error=%v", err == nil, tc.valid, err)
			}
		})
	}
}

func TestValidatePlacementRejectsMulticast(t *testing.T) {
	cases := []struct {
		name, address, pool, server string
	}{
		{"multicast_pool", "224.0.0.2/32", "224.0.0.0/24", "224.0.0.1"},
		{"peer_in_wide_pool", "224.0.0.2/32", "0.0.0.0/0", "10.41.0.1"},
		{"server_in_wide_pool", "10.41.0.2/32", "0.0.0.0/0", "239.255.255.254"},
		{"multicast_p2p", "224.0.0.0/32", "224.0.0.0/31", "224.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer := PeerSpec{AddressIPv4: netip.MustParsePrefix(tc.address)}
			if err := ValidatePlacement(peer, netip.MustParsePrefix(tc.pool), netip.MustParseAddr(tc.server)); !errors.Is(err, ErrPlacement) {
				t.Fatalf("multicast placement must fail: %v", err)
			}
		})
	}
}

func TestValidatePlacementRejectsUnusableEndpoints(t *testing.T) {
	addresses := []struct {
		name, address string
	}{
		{"unspecified", "0.0.0.0"},
		{"loopback", "127.0.0.1"},
		{"loopback_upper", "127.255.255.254"},
		{"link_local", "169.254.0.1"},
		{"link_local_upper", "169.254.255.254"},
		{"limited_broadcast", "255.255.255.255"},
	}
	pool := netip.MustParsePrefix("0.0.0.0/0")
	for _, tc := range addresses {
		t.Run(tc.name+"_peer", func(t *testing.T) {
			peer := PeerSpec{AddressIPv4: netip.PrefixFrom(netip.MustParseAddr(tc.address), 32)}
			if err := ValidatePlacement(peer, pool, netip.MustParseAddr("10.41.0.1")); !errors.Is(err, ErrPlacement) {
				t.Fatalf("unusable peer address must fail: %v", err)
			}
		})
		t.Run(tc.name+"_server", func(t *testing.T) {
			peer := PeerSpec{AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}
			if err := ValidatePlacement(peer, pool, netip.MustParseAddr(tc.address)); !errors.Is(err, ErrPlacement) {
				t.Fatalf("unusable server address must fail: %v", err)
			}
		})
	}

	for _, network := range []string{"0.0.0.0/31", "127.0.0.0/31", "169.254.0.0/31", "255.255.255.254/31"} {
		t.Run("p2p_"+network, func(t *testing.T) {
			pool := netip.MustParsePrefix(network)
			low, high := pool.Addr(), pool.Addr().Next()
			for _, endpoints := range [][2]netip.Addr{{low, high}, {high, low}} {
				peer := PeerSpec{AddressIPv4: netip.PrefixFrom(endpoints[0], 32)}
				if err := ValidatePlacement(peer, pool, endpoints[1]); !errors.Is(err, ErrPlacement) {
					t.Fatalf("unusable point-to-point placement must fail: %v", err)
				}
			}
		})
	}
}

func TestValidatePlacementInvalidZeroValues(t *testing.T) {
	peer := PeerSpec{AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}
	pool, server := netip.MustParsePrefix("10.41.0.0/24"), netip.MustParseAddr("10.41.0.1")
	for _, err := range []error{ValidatePlacement(PeerSpec{}, pool, server), ValidatePlacement(peer, netip.Prefix{}, server), ValidatePlacement(peer, pool, netip.Addr{})} {
		if !errors.Is(err, ErrPlacement) {
			t.Fatalf("invalid placement: %v", err)
		}
	}
}
