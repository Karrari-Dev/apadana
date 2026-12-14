package wgnative

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestKeyParserRejectsMalformedWithoutPanic(t *testing.T) {
	for _, raw := range []string{"", strings.Repeat("A", 44), strings.Repeat("A", 43) + "!", encoded([32]byte{}), encoded(key(1)) + "x", encoded(key(1))[:43], encoded(key(1)) + "\r\n"} {
		t.Run(raw, func(t *testing.T) {
			if _, err := parseKeyLine([]byte(raw)); err == nil {
				t.Fatal("malformed key accepted")
			}
		})
	}
	if got, err := parseKeyLine([]byte(encoded(key(9)) + "\n")); err != nil || got != key(9) {
		t.Fatal("canonical key rejected")
	}
}

func TestPeerParserStrictness(t *testing.T) {
	k := encoded(key(1))
	for _, tc := range []struct{ name, raw string }{
		{"duplicate", k + "\n" + k + "\n"}, {"blank", k + "\n\n"}, {"missing_lf", k}, {"extra_tab", k + "\t\n"}, {"crlf", k + "\r\n"}, {"unicode", k + "é\n"}, {"control", k + "\x00\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePeers([]byte(tc.raw)); err == nil {
				t.Fatal("malformed peers accepted")
			}
		})
	}
	if p, err := parsePeers(nil); err != nil || len(p) != 0 {
		t.Fatal("empty peers rejected")
	}
	if _, err := parsePeers(bytes.Repeat([]byte{'a'}, maxOutput+1)); !errors.Is(err, ErrOutputLimit) {
		t.Fatal(err)
	}
}

func TestKeyedOutputMustMatchPeerSet(t *testing.T) {
	peers := map[[32]byte]struct{}{key(1): {}, key(2): {}}
	a, b := encoded(key(1)), encoded(key(2))
	for _, tc := range []struct{ name, raw string }{
		{"missing", a + "\t10.0.0.1/32\n"}, {"duplicate", a + "\t10.0.0.1/32\n" + a + "\t10.0.0.2/32\n"}, {"unknown", a + "\t10.0.0.1/32\n" + encoded(key(3)) + "\t10.0.0.2/32\n"}, {"extra_column", a + "\t10.0.0.1/32\tx\n" + b + "\t(none)\n"}, {"no_tab", a + "\n" + b + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAllowed([]byte(tc.raw), peers); err == nil {
				t.Fatal("inconsistent snapshot accepted")
			}
		})
	}
}

func TestAllowedParserBoundaries(t *testing.T) {
	peers := map[[32]byte]struct{}{key(1): {}}
	prefix := encoded(key(1)) + "\t"
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"none", "(none)", true}, {"ipv4", "10.0.0.1/32", true}, {"ipv6", "2001:db8::/64", true}, {"mixed", "10.0.0.1/32 2001:db8::/64", true}, {"default", "0.0.0.0/0", true}, {"uncanonical", "10.0.0.1/24", false}, {"empty", "", false}, {"duplicate", "10.0.0.1/32 10.0.0.1/32", false}, {"bad", "not-an-address", false}, {"trailing", "10.0.0.1/32 ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseAllowed([]byte(prefix+tc.value+"\n"), peers)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestKeepaliveParserBoundaries(t *testing.T) {
	peers := map[[32]byte]struct{}{key(1): {}}
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"off", true}, {"0", true}, {"25", true}, {"65535", true}, {"65536", false}, {"-1", false}, {"+1", false}, {"01", false}, {"", false}, {"1.0", false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			_, err := parseKeepalive([]byte(encoded(key(1))+"\t"+tc.value+"\n"), peers)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestPSKParsingOnlyReturnsComparison(t *testing.T) {
	peers := map[[32]byte]struct{}{key(1): {}, key(2): {}}
	expected := key(9)
	raw := []byte(encoded(key(1)) + "\t" + encoded(expected) + "\n" + encoded(key(2)) + "\t(none)\n")
	if match, err := parsePSKMatches(raw, peers, key(1), &expected); err != nil || !match {
		t.Fatal("expected match")
	}
	if match, err := parsePSKMatches(raw, peers, key(2), &expected); err != nil || match {
		t.Fatal("missing psk matched")
	}
	if match, err := parsePSKMatches(raw, peers, key(1), nil); err != nil || match {
		t.Fatal("nil expected psk matched")
	}
	bad := []byte(encoded(key(1)) + "\tsynthetic-secret-invalid\n" + encoded(key(2)) + "\t(none)\n")
	if _, err := parsePSKMatches(bad, peers, key(1), &expected); err == nil || strings.Contains(err.Error(), "synthetic") {
		t.Fatal("unsafe parse error")
	}
	wipe(raw)
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("wipe failed")
	}
}

func TestAllowedParserUsesActualWGScriptFormat(t *testing.T) {
	peers := map[[32]byte]struct{}{key(1): {}}
	prefix := encoded(key(1)) + "\t"
	if _, err := parseAllowed([]byte(prefix+"10.77.0.2/32 2001:db8::/64\n"), peers); err != nil {
		t.Fatal("wg script space-separated IPs rejected")
	}
	if _, err := parseAllowed([]byte(prefix+"10.77.0.2/32,2001:db8::/64\n"), peers); err == nil {
		t.Fatal("dump/set comma syntax accepted as script output")
	}
}
