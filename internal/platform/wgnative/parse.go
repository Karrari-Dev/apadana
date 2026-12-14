package wgnative

import (
	"bytes"
	"net/netip"
)

func parsePeers(raw []byte) (map[[32]byte]struct{}, error) {
	lines, err := splitLines(raw)
	if err != nil {
		return nil, err
	}
	if len(lines) > maxPeers {
		return nil, ErrCapacity
	}
	out := make(map[[32]byte]struct{}, len(lines))
	for _, line := range lines {
		key, err := parseKey(line)
		if err != nil {
			return nil, err
		}
		if _, found := out[key]; found {
			return nil, ErrMalformed
		}
		out[key] = struct{}{}
	}
	return out, nil
}

func keyedLines(raw []byte, peers map[[32]byte]struct{}) (map[[32]byte][]byte, error) {
	lines, err := splitLines(raw)
	if err != nil {
		return nil, err
	}
	if len(lines) != len(peers) {
		return nil, ErrMalformed
	}
	out := make(map[[32]byte][]byte, len(lines))
	for _, line := range lines {
		parts := bytes.SplitN(line, []byte{'\t'}, 3)
		if len(parts) != 2 {
			return nil, ErrMalformed
		}
		key, err := parseKey(parts[0])
		if err != nil {
			return nil, err
		}
		if _, exists := peers[key]; !exists {
			return nil, ErrMalformed
		}
		if _, exists := out[key]; exists {
			return nil, ErrMalformed
		}
		out[key] = parts[1]
	}
	return out, nil
}

func parseAllowed(raw []byte, peers map[[32]byte]struct{}) (map[[32]byte][]netip.Prefix, error) {
	lines, err := keyedLines(raw, peers)
	if err != nil {
		return nil, err
	}
	out := make(map[[32]byte][]netip.Prefix, len(lines))
	for key, value := range lines {
		if bytes.Equal(value, []byte("(none)")) {
			out[key] = nil
			continue
		}

		parts := bytes.SplitN(value, []byte{' '}, 257)
		if len(parts) == 0 || len(parts) > 256 {
			return nil, ErrMalformed
		}
		seen := make(map[netip.Prefix]struct{}, len(parts))
		for _, part := range parts {
			p, err := parsePrefix(string(part))
			if err != nil {
				return nil, err
			}
			if _, duplicate := seen[p]; duplicate {
				return nil, ErrMalformed
			}
			seen[p] = struct{}{}
			out[key] = append(out[key], p)
		}
	}
	return out, nil
}

func parseKeepalive(raw []byte, peers map[[32]byte]struct{}) (map[[32]byte]uint16, error) {
	lines, err := keyedLines(raw, peers)
	if err != nil {
		return nil, err
	}
	out := make(map[[32]byte]uint16, len(lines))
	for key, value := range lines {
		n, err := canonicalUint(string(value))
		if err != nil {
			return nil, err
		}
		out[key] = n
	}
	return out, nil
}

func parsePSKMatches(raw []byte, peers map[[32]byte]struct{}, target [32]byte, expected *[32]byte) (bool, error) {
	lines, err := keyedLines(raw, peers)
	if err != nil {
		return false, err
	}
	match := false
	for key, value := range lines {
		if bytes.Equal(value, []byte("(none)")) {
			continue
		}
		psk, err := parseKey(value)
		if err != nil {
			return false, err
		}
		if key == target && expected != nil {
			match = equalPSK(&psk, expected)
		}
		wipe(psk[:])
	}
	return match, nil
}
