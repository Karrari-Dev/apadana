package wireguard

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var ErrCredentialsInvalid = errors.New("invalid WireGuard credentials or client config")

type ClientKeys struct {
	PrivateKey, PublicKey, PresharedKey [32]byte
}

const redactedClientKeys = "wireguard.ClientKeys{[REDACTED]}"
const redactedClientConfig = "wireguard.ClientConfig{[REDACTED]}"

func (ClientKeys) String() string   { return redactedClientKeys }
func (ClientKeys) GoString() string { return redactedClientKeys }
func (ClientKeys) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedClientKeys)
}

func (k *ClientKeys) Clear() {
	if k != nil {
		clear(k.PrivateKey[:])
		clear(k.PublicKey[:])
		clear(k.PresharedKey[:])
	}
}

func GenerateClientKeys() (ClientKeys, error) {
	return generateClientKeys(rand.Reader)
}

func generateClientKeys(entropy io.Reader) (ClientKeys, error) {
	var keys ClientKeys
	if _, err := io.ReadFull(entropy, keys.PrivateKey[:]); err != nil {
		keys.Clear()
		return ClientKeys{}, ErrCredentialsInvalid
	}
	keys.PrivateKey[0] &= 248
	keys.PrivateKey[31] = keys.PrivateKey[31]&127 | 64
	var err error
	keys.PublicKey, err = PublicFromPrivate(keys.PrivateKey)
	if err != nil {
		keys.Clear()
		return ClientKeys{}, ErrCredentialsInvalid
	}
	if _, err := io.ReadFull(entropy, keys.PresharedKey[:]); err != nil || zeroClientKey(keys.PresharedKey) {
		keys.Clear()
		return ClientKeys{}, ErrCredentialsInvalid
	}
	return keys, nil
}

func zeroClientKey(key [32]byte) bool { return key == ([32]byte{}) }

func clampedClientPrivate(key [32]byte) bool {
	return !zeroClientKey(key) && key[0]&7 == 0 && key[31]&128 == 0 && key[31]&64 != 0
}

func PublicFromPrivate(private [32]byte) ([32]byte, error) {
	defer clear(private[:])
	if !clampedClientPrivate(private) {
		return [32]byte{}, ErrCredentialsInvalid
	}
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return [32]byte{}, ErrCredentialsInvalid
	}
	var public [32]byte
	copy(public[:], key.PublicKey().Bytes())
	if zeroClientKey(public) {
		return [32]byte{}, ErrCredentialsInvalid
	}
	return public, nil
}

func ValidateClientKeys(keys ClientKeys) error {
	defer keys.Clear()
	if zeroClientKey(keys.PresharedKey) || zeroClientKey(keys.PublicKey) {
		return ErrCredentialsInvalid
	}
	public, err := PublicFromPrivate(keys.PrivateKey)
	if err != nil || subtle.ConstantTimeCompare(public[:], keys.PublicKey[:]) != 1 {
		return ErrCredentialsInvalid
	}
	return nil
}

const ClientKeepalive uint16 = 10

type ClientConfig struct {
	Keys                ClientKeys
	AddressIPv4         netip.Prefix
	ServerPublicKey     [32]byte
	Endpoint            string
	DNS                 []netip.Addr
	AllowedIPs          []netip.Prefix
	PersistentKeepalive uint16
}

func (ClientConfig) String() string   { return redactedClientConfig }
func (ClientConfig) GoString() string { return redactedClientConfig }
func (ClientConfig) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedClientConfig)
}

func ValidateEndpointDNS(endpoint string, dns []netip.Addr) error {
	if !validClientEndpoint(endpoint) || len(dns) > 8 {
		return ErrCredentialsInvalid
	}
	var seen [8]netip.Addr
	for i, addr := range dns {
		if !addr.IsValid() || addr.Zone() != "" {
			return ErrCredentialsInvalid
		}

		addr = addr.Unmap()
		for _, previous := range seen[:i] {
			if addr == previous {
				return ErrCredentialsInvalid
			}
		}
		seen[i] = addr
	}
	return nil
}

func validClientEndpoint(endpoint string) bool {

	if len(endpoint) == 0 || len(endpoint) > 260 {
		return false
	}
	for i := range len(endpoint) {
		if endpoint[i] <= ' ' || endpoint[i] >= 127 {
			return false
		}
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || len(port) == 0 || len(port) > 5 {
		return false
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && (ip.Is6() == strings.HasPrefix(endpoint, "["))
	}
	if strings.HasPrefix(endpoint, "[") {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			ch := label[i]
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func validateClientConfig(cfg ClientConfig) error {
	if ValidateClientKeys(cfg.Keys) != nil || zeroClientKey(cfg.ServerPublicKey) || cfg.ServerPublicKey == cfg.Keys.PublicKey {
		return ErrCredentialsInvalid
	}
	if !cfg.AddressIPv4.IsValid() || !cfg.AddressIPv4.Addr().Is4() || cfg.AddressIPv4.Bits() != 32 || !cfg.AddressIPv4.Addr().IsGlobalUnicast() {
		return ErrCredentialsInvalid
	}
	if ValidateEndpointDNS(cfg.Endpoint, cfg.DNS) != nil || len(cfg.AllowedIPs) == 0 || len(cfg.AllowedIPs) > 16 {
		return ErrCredentialsInvalid
	}
	for i, prefix := range cfg.AllowedIPs {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Zone() != "" {
			return ErrCredentialsInvalid
		}
		for _, previous := range cfg.AllowedIPs[:i] {
			if prefix == previous {
				return ErrCredentialsInvalid
			}
		}
	}
	return nil
}

func RenderClientConfig(cfg ClientConfig) ([]byte, error) {
	defer cfg.Keys.Clear()
	if err := validateClientConfig(cfg); err != nil {
		return nil, ErrCredentialsInvalid
	}
	var buf bytes.Buffer
	buf.Grow(2048)
	var encoded [44]byte
	defer clear(encoded[:])
	writeKey := func(key [32]byte) {
		defer clear(key[:])
		base64.StdEncoding.Encode(encoded[:], key[:])
		_, _ = buf.Write(encoded[:])
	}
	buf.WriteString("[Interface]\nPrivateKey = ")
	writeKey(cfg.Keys.PrivateKey)
	buf.WriteString("\nAddress = ")
	buf.WriteString(cfg.AddressIPv4.String())
	if len(cfg.DNS) != 0 {
		buf.WriteString("\nDNS = ")
		for i, addr := range cfg.DNS {
			if i != 0 {
				buf.WriteString(", ")
			}
			buf.WriteString(addr.String())
		}
	}
	buf.WriteString("\n\n[Peer]\nPublicKey = ")
	writeKey(cfg.ServerPublicKey)
	buf.WriteString("\nPresharedKey = ")
	writeKey(cfg.Keys.PresharedKey)
	buf.WriteString("\nEndpoint = ")
	buf.WriteString(cfg.Endpoint)
	buf.WriteString("\nAllowedIPs = ")
	for i, prefix := range cfg.AllowedIPs {
		if i != 0 {
			buf.WriteString(", ")
		}
		buf.WriteString(prefix.String())
	}
	buf.WriteString("\nPersistentKeepalive = ")
	buf.WriteString(strconv.FormatUint(uint64(cfg.PersistentKeepalive), 10))
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}
