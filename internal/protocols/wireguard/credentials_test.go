package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func credentialFixture(t *testing.T) ClientKeys {
	t.Helper()
	raw, err := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	if err != nil {
		t.Fatal("invalid published vector")
	}
	defer clear(raw)
	var keys ClientKeys
	copy(keys.PrivateKey[:], raw)
	keys.PrivateKey[0] &= 248
	keys.PrivateKey[31] = keys.PrivateKey[31]&127 | 64
	keys.PublicKey, err = PublicFromPrivate(keys.PrivateKey)
	if err != nil {
		t.Fatal("cannot derive synthetic public key")
	}
	for i := range keys.PresharedKey {
		keys.PresharedKey[i] = byte(i + 1)
	}
	return keys
}

func configFixture(t *testing.T) ClientConfig {
	t.Helper()
	return ClientConfig{
		Keys: credentialFixture(t), AddressIPv4: netip.MustParsePrefix("10.41.0.2/32"),
		ServerPublicKey: [32]byte{7, 9, 11}, Endpoint: "vpn.example.test:51820",
		DNS:                 []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		PersistentKeepalive: 25,
	}
}

func TestCredentialsPublicFromPublishedVector(t *testing.T) {
	keys := credentialFixture(t)
	defer keys.Clear()
	expected, err := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	if err != nil || !bytes.Equal(keys.PublicKey[:], expected) {
		t.Fatal("X25519 public derivation differs from RFC 7748")
	}
}

func TestCredentialsGenerateValidateAndClear(t *testing.T) {
	publics := make(map[[32]byte]bool)
	for range 16 {
		keys, err := GenerateClientKeys()
		if err != nil || ValidateClientKeys(keys) != nil {
			t.Fatal("generated credentials failed validation")
		}
		if publics[keys.PublicKey] {
			t.Fatal("generated public key repeated")
		}
		publics[keys.PublicKey] = true
		keys.Clear()
		keys.Clear()
		if keys != (ClientKeys{}) {
			t.Fatal("Clear retained key material")
		}
	}
	var absent *ClientKeys
	absent.Clear()
}

func TestCredentialsEntropyFailureReturnsNoMaterial(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil}, {"partial-private", bytes.Repeat([]byte{7}, 31)},
		{"missing-psk", bytes.Repeat([]byte{7}, 32)}, {"partial-psk", bytes.Repeat([]byte{7}, 63)},
		{"zero-psk", make([]byte, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := generateClientKeys(bytes.NewReader(tc.data))
			if !errors.Is(err, ErrCredentialsInvalid) || keys != (ClientKeys{}) {
				t.Fatal("entropy failure returned material or non-sanitized error")
			}
		})
	}
}

func TestCredentialsRejectInvalidKeyBindings(t *testing.T) {
	base := credentialFixture(t)
	defer base.Clear()
	for _, tc := range []struct {
		name   string
		mutate func(*ClientKeys)
	}{
		{"zero-private", func(k *ClientKeys) { clear(k.PrivateKey[:]) }},
		{"low-scalar-bit", func(k *ClientKeys) { k.PrivateKey[0] |= 1 }},
		{"high-scalar-bit", func(k *ClientKeys) { k.PrivateKey[31] |= 128 }},
		{"missing-scalar-bit", func(k *ClientKeys) { k.PrivateKey[31] &^= 64 }},
		{"zero-public", func(k *ClientKeys) { clear(k.PublicKey[:]) }},
		{"different-public", func(k *ClientKeys) { k.PublicKey[5] ^= 1 }},
		{"zero-psk", func(k *ClientKeys) { clear(k.PresharedKey[:]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := base
			defer keys.Clear()
			tc.mutate(&keys)
			if !errors.Is(ValidateClientKeys(keys), ErrCredentialsInvalid) {
				t.Fatal("invalid credential binding accepted")
			}
		})
	}
	for _, private := range [][32]byte{{}, {1}, {31: 128}} {
		if got, err := PublicFromPrivate(private); !errors.Is(err, ErrCredentialsInvalid) || got != ([32]byte{}) {
			t.Fatal("invalid private scalar returned public material")
		}
	}
}

func TestCredentialsFormattingRedactsAllMaterial(t *testing.T) {
	cfg := configFixture(t)
	defer cfg.Keys.Clear()
	for _, text := range []string{cfg.Keys.String(), cfg.Keys.GoString(), cfg.String(), cfg.GoString()} {
		if !strings.Contains(text, "REDACTED") {
			t.Fatal("direct formatting method did not redact")
		}
	}
	for _, value := range []any{cfg.Keys, &cfg.Keys, cfg, &cfg} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			text := fmt.Sprintf(format, value)
			if !strings.Contains(text, "REDACTED") {
				t.Fatal("formatter did not explicitly redact")
			}
			for _, material := range [][32]byte{cfg.Keys.PrivateKey, cfg.Keys.PublicKey, cfg.Keys.PresharedKey} {
				if strings.Contains(text, base64.StdEncoding.EncodeToString(material[:])) || strings.Contains(text, hex.EncodeToString(material[:])) {
					t.Fatal("formatter exposed key material")
				}
			}
		}
	}
}

func TestCredentialsEndpointDNSAccepted(t *testing.T) {
	longHost := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	for _, endpoint := range []string{
		"192.0.2.1:1", "[2001:db8::1]:65535", "vpn.example.test:51820", "VPN-1.example.test.:51820", "vpn:51820", longHost + ".:65535",
	} {
		t.Run(fmt.Sprint(len(endpoint), "-", strings.HasPrefix(endpoint, "[")), func(t *testing.T) {
			if err := ValidateEndpointDNS(endpoint, []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2001:4860:4860::8888")}); err != nil {
				t.Fatal("valid IP or DNS endpoint rejected")
			}
		})
	}
	if err := ValidateEndpointDNS("vpn.example.test:51820", nil); err != nil {
		t.Fatal("optional DNS rejected")
	}
}

func TestCredentialsRejectEndpointInjection(t *testing.T) {
	for name, endpoint := range map[string]string{
		"empty": "", "no-port": "vpn.example.test", "zero-port": "vpn.example.test:0", "large-port": "vpn.example.test:65536",
		"signed-port": "vpn.example.test:+51820", "service-port": "vpn.example.test:https", "empty-host": ":51820",
		"raw-ipv6": "2001:db8::1:51820", "ipv6-zone": "[fe80::1%eth0]:51820", "dns-brackets": "[vpn.example.test]:51820",
		"leading-space": " vpn.example.test:51820", "trailing-space": "vpn.example.test:51820 ", "tab": "vpn.example.test:\t51820",
		"newline": "vpn.example.test:51820\nPostUp = id", "carriage-return": "vpn.example.test:51820\rPreDown = id",
		"userinfo": "user@vpn.example.test:51820", "url": "https://vpn.example.test:51820", "path": "vpn.example.test/path:51820",
		"query": "vpn.example.test?x:51820", "comment": "vpn.example.test#x:51820", "unicode": "وی‌پی‌ان.test:51820",
		"underscore": "vpn_one.test:51820", "empty-label": "vpn..test:51820", "leading-hyphen": "-vpn.test:51820",
		"trailing-hyphen": "vpn-.test:51820", "long-label": strings.Repeat("a", 64) + ".test:51820",
		"nul": "vpn.example.test\x00:51820", "oversized": strings.Repeat("a", 512) + ":51820",
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateEndpointDNS(endpoint, nil), ErrCredentialsInvalid) {
				t.Fatal("invalid endpoint accepted")
			}
		})
	}
}

func TestCredentialsRejectInvalidDNS(t *testing.T) {
	for name, dns := range map[string][]netip.Addr{
		"invalid": {{}}, "zone": {netip.MustParseAddr("fe80::1%eth0")},
		"duplicate":        {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.1.1.1")},
		"mapped-duplicate": {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("::ffff:1.1.1.1")},
		"over-limit":       make([]netip.Addr, 9),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateEndpointDNS("vpn.example.test:51820", dns), ErrCredentialsInvalid) {
				t.Fatal("invalid DNS accepted")
			}
		})
	}
}

func TestCredentialsRenderDeterministicSafeWGQuick(t *testing.T) {
	cfg := configFixture(t)
	defer cfg.Keys.Clear()
	before := cfg.Keys
	defer before.Clear()
	first, err := RenderClientConfig(cfg)
	defer clear(first)
	second, secondErr := RenderClientConfig(cfg)
	defer clear(second)
	if err != nil || secondErr != nil || !bytes.Equal(first, second) || cfg.Keys != before {
		t.Fatal("export changed credentials or rendered inconsistently")
	}
	expected := "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(cfg.Keys.PrivateKey[:]) +
		"\nAddress = 10.41.0.2/32\nDNS = 1.1.1.1, 2606:4700:4700::1111\n\n[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(cfg.ServerPublicKey[:]) +
		"\nPresharedKey = " + base64.StdEncoding.EncodeToString(cfg.Keys.PresharedKey[:]) +
		"\nEndpoint = vpn.example.test:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
	if string(first) != expected || !compatibleConfigSyntax(first, false) {
		t.Fatal("unexpected wg-quick structure, key encoding or directive order")
	}
}

func TestCredentialsRenderBoundaries(t *testing.T) {
	for _, keepalive := range []uint16{0, 65535} {
		t.Run(fmt.Sprint(keepalive), func(t *testing.T) {
			cfg := configFixture(t)
			defer cfg.Keys.Clear()
			cfg.AddressIPv4 = netip.MustParsePrefix("192.0.2.9/32")
			cfg.Endpoint = "[2001:db8::9]:65535"
			cfg.PersistentKeepalive = keepalive
			cfg.DNS = nil
			cfg.AllowedIPs = nil
			for i := range 16 {
				cfg.AllowedIPs = append(cfg.AllowedIPs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 42, byte(i), 0}), 24))
			}
			for i := range 8 {
				cfg.DNS = append(cfg.DNS, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}))
			}
			data, err := RenderClientConfig(cfg)
			defer clear(data)
			if err != nil || !compatibleConfigSyntax(data, false) || !bytes.Contains(data, []byte("PersistentKeepalive = "+fmt.Sprint(keepalive)+"\n")) {
				t.Fatal("valid field boundary rejected or changed")
			}
			cfg.DNS = nil
			data, err = RenderClientConfig(cfg)
			defer clear(data)
			if err != nil || bytes.Contains(data, []byte("DNS =")) {
				t.Fatal("optional DNS rendered incorrectly")
			}
		})
	}
}

func TestCredentialsRenderRejectsInvalidConfig(t *testing.T) {
	for name, mutate := range map[string]func(*ClientConfig){
		"keys":                func(c *ClientConfig) { c.Keys.PublicKey[0] ^= 1 },
		"server-zero":         func(c *ClientConfig) { clear(c.ServerPublicKey[:]) },
		"server-is-client":    func(c *ClientConfig) { c.ServerPublicKey = c.Keys.PublicKey },
		"address-invalid":     func(c *ClientConfig) { c.AddressIPv4 = netip.Prefix{} },
		"address-ipv6":        func(c *ClientConfig) { c.AddressIPv4 = netip.MustParsePrefix("2001:db8::2/128") },
		"address-subnet":      func(c *ClientConfig) { c.AddressIPv4 = netip.MustParsePrefix("10.41.0.2/24") },
		"address-loopback":    func(c *ClientConfig) { c.AddressIPv4 = netip.MustParsePrefix("127.0.0.1/32") },
		"address-multicast":   func(c *ClientConfig) { c.AddressIPv4 = netip.MustParsePrefix("224.0.0.1/32") },
		"address-link-local":  func(c *ClientConfig) { c.AddressIPv4 = netip.MustParsePrefix("169.254.1.1/32") },
		"address-unspecified": func(c *ClientConfig) { c.AddressIPv4 = netip.MustParsePrefix("0.0.0.0/32") },
		"endpoint":            func(c *ClientConfig) { c.Endpoint += "\nPostUp = id" },
		"dns":                 func(c *ClientConfig) { c.DNS = []netip.Addr{{}} },
		"allowed-empty":       func(c *ClientConfig) { c.AllowedIPs = nil },
		"allowed-invalid":     func(c *ClientConfig) { c.AllowedIPs = []netip.Prefix{{}} },
		"allowed-unmasked":    func(c *ClientConfig) { c.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.41.0.2/24")} },
		"allowed-duplicate":   func(c *ClientConfig) { c.AllowedIPs = append(c.AllowedIPs, c.AllowedIPs[0]) },
		"allowed-over-limit":  func(c *ClientConfig) { c.AllowedIPs = make([]netip.Prefix, 17) },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := configFixture(t)
			defer cfg.Keys.Clear()
			mutate(&cfg)
			data, err := RenderClientConfig(cfg)
			defer clear(data)
			if !errors.Is(err, ErrCredentialsInvalid) || len(data) != 0 {
				t.Fatal("invalid config returned output or non-sanitized error")
			}
		})
	}
}

func compatibleConfigSyntax(data []byte, stripped bool) bool {
	section := ""
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		if line == "[Interface]" || line == "[Peer]" {
			if seen[line] {
				return false
			}
			seen[line], section = true, line
			continue
		}
		name, value, ok := strings.Cut(line, " = ")
		if !ok || value == "" || seen[section+name] {
			return false
		}
		seen[section+name] = true
		switch name {
		case "PrivateKey", "PublicKey", "PresharedKey":
			if name == "PrivateKey" && section != "[Interface]" || name != "PrivateKey" && section != "[Peer]" {
				return false
			}
			decoded, err := base64.StdEncoding.Strict().DecodeString(value)
			valid := err == nil && len(decoded) == 32
			clear(decoded)
			if !valid {
				return false
			}
		case "Address", "DNS":
			if stripped || section != "[Interface]" {
				return false
			}
		case "Endpoint", "AllowedIPs", "PersistentKeepalive":
			if section != "[Peer]" {
				return false
			}
		default:
			return false
		}
	}
	for _, required := range []string{"[Interface]", "[Peer]", "[Interface]PrivateKey", "[Peer]PublicKey", "[Peer]PresharedKey", "[Peer]Endpoint", "[Peer]AllowedIPs", "[Peer]PersistentKeepalive"} {
		if !seen[required] {
			return false
		}
	}
	return stripped || seen["[Interface]Address"]
}

func TestCredentialsWGQuickStripCompatibility(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native wg-quick parser requires Linux; pure syntax checks run separately")
	}
	if os.Geteuid() != 0 {
		t.Skip("native wg-quick strip wrapper requires root; dedicated privileged parser gate is NOT_RUN here")
	}
	const parser = "/usr/bin/wg-quick"
	if _, err := os.Stat(parser); err != nil {
		t.Skip("native wg-quick parser is not installed")
	}
	cfg := configFixture(t)
	defer cfg.Keys.Clear()
	data, err := RenderClientConfig(cfg)
	defer clear(data)
	if err != nil {
		t.Fatal("cannot render synthetic native-parser input")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("cannot restrict synthetic fixture directory")
	}
	path := filepath.Join(dir, "apdtcred0.conf")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal("cannot write private synthetic parser fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, parser, "strip", path)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + dir}
	output, err := cmd.Output()
	defer clear(output)
	if err != nil || !compatibleConfigSyntax(output, true) {
		t.Fatal("native wg-quick parser rejected synthetic export or changed required directives")
	}
}
