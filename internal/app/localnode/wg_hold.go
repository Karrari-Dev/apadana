package localnode

import (
	"encoding/base64"
	"sync"

	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

var (
	seatMu     sync.Mutex
	seatedKeys map[string]struct{}
	seatsKnown bool
)

type seatMeter struct {
	start int64
	rx    int64
	tx    int64
}

func meterSeats(now int64, rows []sessionview.Row, held map[string]seatMeter) ([]sessionview.Row, map[string]seatMeter) {
	if now < 1 {
		now = 1
	}
	next := make(map[string]seatMeter, len(rows))
	out := make([]sessionview.Row, len(rows))
	copy(out, rows)
	for i, row := range out {
		meter, ok := held[row.ID]
		if row.ID == "" || !ok || row.Up < meter.rx || row.Down < meter.tx {
			meter = seatMeter{start: now, rx: row.Up, tx: row.Down}
		}
		next[row.ID] = meter
		row.Up -= meter.rx
		row.Down -= meter.tx
		row.Connected = meter.start
		out[i] = row
	}
	return out, next
}

func noteWireGuardSeats(peers []sessioncount.Peer) {
	next := make(map[string]struct{}, len(peers))
	for _, peer := range peers {
		if peer.Handshake > 0 && peer.Key != "" {
			next[peer.Key] = struct{}{}
		}
	}
	seatMu.Lock()
	seatedKeys = next
	seatsKnown = true
	seatMu.Unlock()
}

func wireGuardSeatApproved(key [32]byte) bool {
	seatMu.Lock()
	defer seatMu.Unlock()
	_, ok := seatedKeys[base64.StdEncoding.EncodeToString(key[:])]
	return seatsKnown && ok
}

func wireGuardBillable(key [32]byte) bool {
	seatMu.Lock()
	defer seatMu.Unlock()
	if !seatsKnown {
		return true
	}
	_, ok := seatedKeys[base64.StdEncoding.EncodeToString(key[:])]
	return ok
}
