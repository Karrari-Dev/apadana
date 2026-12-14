package wgnative

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/protocols/wireguard"
)

const (
	maxPeers  = wireguard.MaxPeersPerInterface
	maxOutput = 64 << 20
	maxStderr = 4 << 10
)

var (
	ErrInvalid     = errors.New("invalid wireguard native request")
	ErrUnsupported = errors.New("wireguard native platform unsupported")
	ErrIdentity    = errors.New("wireguard interface identity mismatch")
	ErrMalformed   = errors.New("invalid wireguard native response")
	ErrConflict    = errors.New("wireguard peer address conflict")
	ErrCapacity    = errors.New("wireguard native peer limit reached")
	ErrNative      = errors.New("wireguard native operation failed")
	ErrTimeout     = errors.New("wireguard native operation timed out")
	ErrCanceled    = errors.New("wireguard native operation canceled")
	ErrOutputLimit = errors.New("wireguard native output limit exceeded")
	ErrVerify      = errors.New("wireguard native verification failed")
	ErrGuardDenied = errors.New("wireguard native mutation guard denied")
)

type Interface struct {
	Name      string
	Index     int
	PublicKey [32]byte
}

type Peer struct {
	PublicKey   [32]byte
	AddressIPv4 netip.Prefix
}

type Observation struct {
	Present      bool
	Matches      bool
	AddressInUse bool
	PeerCount    int

	StaleKey [32]byte
}

type MutationGuard func(context.Context) error

type runFunc func(context.Context, []string, *[32]byte, MutationGuard) ([]byte, error)
type runManyFunc func(context.Context, []string, [][32]byte, MutationGuard) ([]byte, error)

type Driver struct {
	run        runFunc
	runMany    runManyFunc
	checkIndex func(Interface) error
}

func New() (*Driver, error) { return newPlatformDriver() }

func validInterface(i Interface) bool {
	if len(i.Name) == 0 || len(i.Name) >= 16 || i.Index <= 0 || i.PublicKey == ([32]byte{}) {
		return false
	}
	for _, c := range i.Name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return i.Name != "." && i.Name != ".." && i.Name != "all" && i.Name != "interfaces" && i.Name[0] != '-'
}

func validPeer(p Peer) bool {
	return p.PublicKey != ([32]byte{}) && p.AddressIPv4.IsValid() && p.AddressIPv4.Addr().Is4() && p.AddressIPv4.Bits() == 32 && p.AddressIPv4.Addr().IsGlobalUnicast()
}

func (d *Driver) validate(ctx context.Context, i Interface, p Peer) error {
	if ctx == nil || d == nil || d.run == nil || d.checkIndex == nil || !validInterface(i) || !validPeer(p) || p.PublicKey == i.PublicKey {
		return ErrInvalid
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	return nil
}

func contextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	if ctx.Err() != nil {
		return ErrCanceled
	}
	return nil
}

func (d *Driver) identity(ctx context.Context, i Interface) error {
	if err := d.checkIndex(i); err != nil {
		return ErrIdentity
	}
	b, err := d.run(ctx, []string{"show", i.Name, "public-key"}, nil, nil)
	if err != nil {
		return err
	}
	defer wipe(b)
	key, err := parseKeyLine(b)
	if err != nil || key != i.PublicKey {
		return ErrIdentity
	}
	return nil
}

func (d *Driver) Observe(ctx context.Context, i Interface, p Peer, expectedPSK *[32]byte) (Observation, error) {
	if err := d.validate(ctx, i, p); err != nil {
		return Observation{}, err
	}
	if expectedPSK != nil && *expectedPSK == ([32]byte{}) {
		return Observation{}, ErrInvalid
	}
	if err := d.identity(ctx, i); err != nil {
		return Observation{}, err
	}
	b, err := d.run(ctx, []string{"show", i.Name, "peers"}, nil, nil)
	if err != nil {
		return Observation{}, err
	}
	peers, err := parsePeers(b)
	wipe(b)
	if err != nil {
		return Observation{}, err
	}
	if len(peers) > maxPeers {
		return Observation{}, ErrCapacity
	}
	b, err = d.run(ctx, []string{"show", i.Name, "allowed-ips"}, nil, nil)
	if err != nil {
		return Observation{}, err
	}
	allowed, err := parseAllowed(b, peers)
	wipe(b)
	if err != nil {
		return Observation{}, err
	}
	_, present := peers[p.PublicKey]
	o := Observation{Present: present, PeerCount: len(peers)}
	var stale [32]byte
	staleCount := 0
	for key, prefixes := range allowed {
		if key == p.PublicKey {
			continue
		}
		for _, prefix := range prefixes {
			if prefix.Contains(p.AddressIPv4.Addr()) {
				o.AddressInUse = true
			}
			if prefix == p.AddressIPv4 {
				stale = key
				staleCount++
			}
		}
	}
	if staleCount == 1 {
		o.StaleKey = stale
	}
	if present && expectedPSK != nil {
		b, err = d.run(ctx, []string{"show", i.Name, "persistent-keepalive"}, nil, nil)
		if err != nil {
			return Observation{}, err
		}
		keepalive, err := parseKeepalive(b, peers)
		wipe(b)
		if err != nil {
			return Observation{}, err
		}
		b, err = d.run(ctx, []string{"show", i.Name, "preshared-keys"}, nil, nil)
		if err != nil {
			return Observation{}, err
		}
		pskMatches, err := parsePSKMatches(b, peers, p.PublicKey, expectedPSK)
		wipe(b)
		if err != nil {
			return Observation{}, err
		}
		ips := allowed[p.PublicKey]
		o.Matches = len(ips) == 1 && ips[0] == p.AddressIPv4 && keepalive[p.PublicKey] == 0 && pskMatches
	}
	if err := d.identity(ctx, i); err != nil {
		return Observation{}, err
	}
	return o, nil
}

func (d *Driver) Ensure(ctx context.Context, i Interface, p Peer, psk [32]byte, guard MutationGuard) error {
	if guard == nil {
		return ErrGuardDenied
	}
	if err := d.validate(ctx, i, p); err != nil {
		return err
	}
	if psk == ([32]byte{}) {
		return ErrInvalid
	}
	defer wipe(psk[:])
	o, err := d.Observe(ctx, i, p, &psk)
	if err != nil {
		return err
	}
	if o.AddressInUse {
		return ErrConflict
	}
	if !o.Present && o.PeerCount >= maxPeers {
		return ErrCapacity
	}
	if o.Matches {
		return nil
	}
	if err := d.identity(ctx, i); err != nil {
		return err
	}
	args := []string{"set", i.Name, "peer", base64.StdEncoding.EncodeToString(p.PublicKey[:]), "preshared-key", "/proc/self/fd/3", "allowed-ips", p.AddressIPv4.String(), "persistent-keepalive", "0"}
	b, err := d.run(ctx, args, &psk, guard)
	wipe(b)
	if err != nil {
		return err
	}
	if err := d.identity(ctx, i); err != nil {
		return err
	}
	o, err = d.Observe(ctx, i, p, &psk)
	if err != nil {
		return err
	}
	if !o.Present || !o.Matches || o.AddressInUse {
		return ErrVerify
	}
	return nil
}

func (d *Driver) EnsureMany(ctx context.Context, i Interface, peers []Peer, psks [][32]byte, guard MutationGuard) error {
	if guard == nil || len(peers) < 1 || len(peers) != len(psks) || len(peers) > 200 {
		return ErrInvalid
	}
	if len(peers) == 1 {
		return d.Ensure(ctx, i, peers[0], psks[0], guard)
	}
	if d == nil || d.runMany == nil {
		return ErrUnsupported
	}
	seenKey := map[[32]byte]bool{}
	seenAddr := map[netip.Prefix]bool{}
	for n, p := range peers {
		if err := d.validate(ctx, i, p); err != nil {
			return err
		}
		if psks[n] == ([32]byte{}) || seenKey[p.PublicKey] || seenAddr[p.AddressIPv4] {
			return ErrInvalid
		}
		seenKey[p.PublicKey] = true
		seenAddr[p.AddressIPv4] = true
	}
	if err := d.identity(ctx, i); err != nil {
		return err
	}
	args := []string{"set", i.Name}
	secrets := make([][32]byte, len(peers))
	for n, p := range peers {
		secrets[n] = psks[n]
		args = append(args, "peer", base64.StdEncoding.EncodeToString(p.PublicKey[:]), "preshared-key", "/proc/self/fd/"+strconv.Itoa(3+n), "allowed-ips", p.AddressIPv4.String(), "persistent-keepalive", "0")
	}
	b, err := d.runMany(ctx, args, secrets, guard)
	for n := range secrets {
		wipe(secrets[n][:])
	}
	wipe(b)
	if err != nil {
		return err
	}
	return d.identity(ctx, i)
}

func (d *Driver) ObserveMany(ctx context.Context, i Interface, peers []Peer, psks [][32]byte) ([]Observation, error) {
	if d == nil || len(peers) < 1 || len(peers) != len(psks) || len(peers) > 200 {
		return nil, ErrInvalid
	}
	for n, p := range peers {
		if err := d.validate(ctx, i, p); err != nil {
			return nil, err
		}
		if psks[n] == ([32]byte{}) {
			return nil, ErrInvalid
		}
	}
	if err := d.identity(ctx, i); err != nil {
		return nil, err
	}
	b, err := d.run(ctx, []string{"show", i.Name, "peers"}, nil, nil)
	if err != nil {
		return nil, err
	}
	known, err := parsePeers(b)
	wipe(b)
	if err != nil {
		return nil, err
	}
	if len(known) > maxPeers {
		return nil, ErrCapacity
	}
	b, err = d.run(ctx, []string{"show", i.Name, "allowed-ips"}, nil, nil)
	if err != nil {
		return nil, err
	}
	allowed, err := parseAllowed(b, known)
	wipe(b)
	if err != nil {
		return nil, err
	}
	b, err = d.run(ctx, []string{"show", i.Name, "persistent-keepalive"}, nil, nil)
	if err != nil {
		return nil, err
	}
	keepalive, err := parseKeepalive(b, known)
	wipe(b)
	if err != nil {
		return nil, err
	}
	b, err = d.run(ctx, []string{"show", i.Name, "preshared-keys"}, nil, nil)
	if err != nil {
		return nil, err
	}
	pskRaw := append([]byte(nil), b...)
	wipe(b)
	defer wipe(pskRaw)
	out := make([]Observation, len(peers))
	for n, p := range peers {
		_, present := known[p.PublicKey]
		o := Observation{Present: present, PeerCount: len(known)}
		var stale [32]byte
		staleCount := 0
		for key, prefixes := range allowed {
			if key == p.PublicKey {
				continue
			}
			for _, prefix := range prefixes {
				if prefix.Contains(p.AddressIPv4.Addr()) {
					o.AddressInUse = true
				}
				if prefix == p.AddressIPv4 {
					stale = key
					staleCount++
				}
			}
		}
		if staleCount == 1 {
			o.StaleKey = stale
		}
		expected := psks[n]
		matched, matchErr := parsePSKMatches(pskRaw, known, p.PublicKey, &expected)
		wipe(expected[:])
		if matchErr != nil {
			return nil, matchErr
		}
		ips := allowed[p.PublicKey]
		o.Matches = present && len(ips) == 1 && ips[0] == p.AddressIPv4 && keepalive[p.PublicKey] == 0 && matched
		out[n] = o
	}
	if err = d.identity(ctx, i); err != nil {
		return nil, err
	}
	return out, nil
}

func (d *Driver) Remove(ctx context.Context, i Interface, key [32]byte, guard MutationGuard) error {
	if guard == nil {
		return ErrGuardDenied
	}

	if ctx == nil || d == nil || d.run == nil || d.checkIndex == nil || !validInterface(i) || key == ([32]byte{}) {
		return ErrInvalid
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	if err := d.identity(ctx, i); err != nil {
		return err
	}
	b, err := d.run(ctx, []string{"show", i.Name, "peers"}, nil, nil)
	if err != nil {
		return err
	}
	peers, err := parsePeers(b)
	wipe(b)
	if err != nil {
		return err
	}
	if err := d.identity(ctx, i); err != nil {
		return err
	}
	if _, exists := peers[key]; !exists {
		return nil
	}
	b, err = d.run(ctx, []string{"set", i.Name, "peer", base64.StdEncoding.EncodeToString(key[:]), "remove"}, nil, guard)
	wipe(b)
	if err != nil {
		return err
	}
	if err := d.identity(ctx, i); err != nil {
		return err
	}
	b, err = d.run(ctx, []string{"show", i.Name, "peers"}, nil, nil)
	if err != nil {
		return err
	}
	peers, err = parsePeers(b)
	wipe(b)
	if err != nil {
		return err
	}
	if _, exists := peers[key]; exists {
		return ErrVerify
	}
	return nil
}

func parseKey(raw []byte) ([32]byte, error) {
	var key [32]byte
	if len(raw) != 44 {
		return key, ErrMalformed
	}
	var decoded [33]byte
	defer wipe(decoded[:])
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], raw)
	if err != nil || n != len(key) {
		return [32]byte{}, ErrMalformed
	}
	copy(key[:], decoded[:32])
	if key == ([32]byte{}) {
		return [32]byte{}, ErrMalformed
	}
	return key, nil
}

func parseKeyLine(raw []byte) ([32]byte, error) {
	if len(raw) == 45 && raw[44] == '\n' {
		raw = raw[:44]
	}
	return parseKey(raw)
}

func wipe(b []byte) {
	for n := range b {
		b[n] = 0
	}
}

func canonicalUint(s string) (uint16, error) {
	if s == "off" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, ErrMalformed
	}
	return uint16(v), nil
}

func splitLines(raw []byte) ([][]byte, error) {
	if len(raw) > maxOutput {
		return nil, ErrOutputLimit
	}
	if len(raw) == 0 {
		return nil, nil
	}

	if raw[len(raw)-1] != '\n' {
		return nil, ErrMalformed
	}
	var lines [][]byte
	start := 0
	for n, c := range raw {
		if c == '\n' {
			if n == start {
				return nil, ErrMalformed
			}

			if len(lines) == maxPeers {
				return nil, ErrCapacity
			}
			lines = append(lines, raw[start:n])
			start = n + 1
		} else if c < 32 && c != '\t' || c > 126 {
			return nil, ErrMalformed
		}
	}
	return lines, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || p != p.Masked() || p.String() != strings.TrimSpace(s) {
		return netip.Prefix{}, ErrMalformed
	}
	return p, nil
}

func equalPSK(a, b *[32]byte) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }
