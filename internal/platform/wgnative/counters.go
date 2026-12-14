package wgnative

import (
	"bytes"
	"context"
	"sort"
	"strconv"
	"time"
)

type PeerCounters struct {
	PublicKey                   [32]byte
	ReceiveBytes, TransmitBytes uint64
	LastHandshake               time.Time
}

const maxHandshakeUnix = uint64(253402300799)

func (d *Driver) ReadCounters(ctx context.Context, i Interface) ([]PeerCounters, error) {
	if ctx == nil || d == nil || d.run == nil || d.checkIndex == nil || !validInterface(i) {
		return nil, ErrInvalid
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if err := d.identity(ctx, i); err != nil {
		return nil, err
	}
	raw, err := d.run(ctx, []string{"show", i.Name, "transfer"}, nil, nil)
	if err != nil {
		wipe(raw)
		return nil, err
	}
	peers, err := parseTransfer(raw)
	wipe(raw)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	raw, err = d.run(ctx, []string{"show", i.Name, "latest-handshakes"}, nil, nil)
	if err != nil {
		wipe(raw)
		return nil, err
	}
	err = addHandshakes(raw, peers)
	wipe(raw)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if err := d.identity(ctx, i); err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	out := make([]PeerCounters, 0, len(peers))
	for _, p := range peers {
		out = append(out, p)
	}
	sort.Slice(out, func(a, b int) bool {
		return bytes.Compare(out[a].PublicKey[:], out[b].PublicKey[:]) < 0
	})
	return out, nil
}

func parseTransfer(raw []byte) (map[[32]byte]PeerCounters, error) {
	lines, err := splitLines(raw)
	if err != nil {
		return nil, err
	}
	peers := make(map[[32]byte]PeerCounters, len(lines))
	for _, line := range lines {
		parts := bytes.SplitN(line, []byte{'\t'}, 4)
		if len(parts) != 3 {
			return nil, ErrMalformed
		}
		key, err := parseKey(parts[0])
		if err != nil {
			return nil, ErrMalformed
		}
		if _, duplicate := peers[key]; duplicate {
			return nil, ErrMalformed
		}
		rx, err := decimalUint64(parts[1])
		if err != nil {
			return nil, err
		}
		tx, err := decimalUint64(parts[2])
		if err != nil {
			return nil, err
		}
		peers[key] = PeerCounters{PublicKey: key, ReceiveBytes: rx, TransmitBytes: tx}
	}
	return peers, nil
}

func addHandshakes(raw []byte, peers map[[32]byte]PeerCounters) error {
	lines, err := splitLines(raw)
	if err != nil {
		return err
	}
	if len(lines) != len(peers) {
		return ErrMalformed
	}
	seen := make(map[[32]byte]struct{}, len(lines))
	for _, line := range lines {
		parts := bytes.SplitN(line, []byte{'\t'}, 3)
		if len(parts) != 2 {
			return ErrMalformed
		}
		key, err := parseKey(parts[0])
		if err != nil {
			return ErrMalformed
		}
		p, exists := peers[key]
		if !exists {
			return ErrMalformed
		}
		if _, duplicate := seen[key]; duplicate {
			return ErrMalformed
		}
		seconds, err := decimalUint64(parts[1])
		if err != nil || seconds > maxHandshakeUnix {
			return ErrMalformed
		}
		if seconds != 0 {
			p.LastHandshake = time.Unix(int64(seconds), 0).UTC()
		}
		seen[key] = struct{}{}
		peers[key] = p
	}
	return nil
}

func decimalUint64(raw []byte) (uint64, error) {
	if len(raw) == 0 || len(raw) > 20 || len(raw) > 1 && raw[0] == '0' {
		return 0, ErrMalformed
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, ErrMalformed
		}
	}
	v, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0, ErrMalformed
	}
	return v, nil
}
