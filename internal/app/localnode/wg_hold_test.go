package localnode

import (
	"encoding/base64"
	"testing"

	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

func TestWireGuardSeatDecidesWhatIsBilled(t *testing.T) {
	t.Cleanup(func() {
		seatMu.Lock()
		seatedKeys = nil
		seatsKnown = false
		seatMu.Unlock()
	})
	var key [32]byte
	key[0] = 9
	if !wireGuardBillable(key) {
		t.Fatal("an unread seat list blocked billing")
	}
	noteWireGuardSeats(nil)
	if wireGuardBillable(key) {
		t.Fatal("an empty seat list still billed")
	}
	noteWireGuardSeats([]sessioncount.Peer{{Key: base64.StdEncoding.EncodeToString(key[:]), Handshake: 50}})
	if !wireGuardBillable(key) {
		t.Fatal("a seated peer was not billed")
	}
	noteWireGuardSeats([]sessioncount.Peer{{Key: base64.StdEncoding.EncodeToString(key[:])}})
	if wireGuardBillable(key) {
		t.Fatal("a released seat stayed billed")
	}
}

func TestWireGuardSessionCountsOnlyThisConnection(t *testing.T) {
	row := sessionview.Row{Protocol: "wireguard", ID: "peer", Subject: "mamad", Up: 100, Down: 1000, Connected: 10}
	first, held := meterSeats(50, []sessionview.Row{row}, nil)
	if first[0].Up != 0 || first[0].Down != 0 || first[0].Connected != 50 {
		t.Fatal("the first sighting kept the lifetime counter")
	}
	row.Up, row.Down, row.Connected = 140, 1600, 70
	second, held := meterSeats(80, []sessionview.Row{row}, held)
	if second[0].Up != 40 || second[0].Down != 600 || second[0].Connected != 50 {
		t.Fatal("later traffic was not limited to this connection")
	}
	row.Up, row.Down = 10, 10
	reset, held := meterSeats(90, []sessionview.Row{row}, held)
	if reset[0].Up != 0 || reset[0].Down != 0 || reset[0].Connected != 90 {
		t.Fatal("a dropped counter stayed on the old connection")
	}
	again, left := meterSeats(100, nil, held)
	if len(again) != 0 || len(left) != 0 {
		t.Fatal("a departed peer stayed metered")
	}
	back, _ := meterSeats(110, []sessionview.Row{{Protocol: "wireguard", ID: "peer", Up: 10, Down: 10}}, map[string]seatMeter{})
	if back[0].Up != 0 || back[0].Connected != 110 {
		t.Fatal("a new connection kept the previous meter")
	}
}

func TestWireGuardConnectionSeatFailsClosedBeforeAnyObservation(t *testing.T) {
	seatMu.Lock()
	previous, known := seatedKeys, seatsKnown
	seatedKeys, seatsKnown = nil, false
	seatMu.Unlock()
	t.Cleanup(func() {
		seatMu.Lock()
		seatedKeys, seatsKnown = previous, known
		seatMu.Unlock()
	})
	key := [32]byte{8}
	if wireGuardSeatApproved(key) {
		t.Fatal("wireguard admitted before a seat was accepted")
	}
	noteWireGuardSeats([]sessioncount.Peer{{Key: base64.StdEncoding.EncodeToString(key[:]), Handshake: 1}})
	if !wireGuardSeatApproved(key) || wireGuardSeatApproved([32]byte{9}) {
		t.Fatal("approved seat was not restricted to its own peer")
	}
	noteWireGuardSeats(nil)
	if wireGuardSeatApproved(key) {
		t.Fatal("released wireguard seat still permitted traffic")
	}
}
