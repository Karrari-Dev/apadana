//go:build linux

package localnode

import (
	"path/filepath"
	"testing"
	"time"

	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

const publishKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func seatAnswers(t *testing.T, hold int) *[]string {
	t.Helper()
	calls := &[]string{}
	prevCall, prevDropped := wireSeatCall, quietDropped
	wireSeatCall = func(_ time.Time, _, _ uint32, action, user, instance string) int {
		*calls = append(*calls, action+" "+user+" "+instance)
		if action == "hold" {
			return hold
		}
		return 0
	}
	quietDropped = map[string]bool{}
	wgHoldMu.Lock()
	prevRows, prevMeters, prevKeys := wgHoldRows, wgSeatMeters, wgKeys
	wgHoldMu.Unlock()
	t.Cleanup(func() {
		wireSeatCall, quietDropped = prevCall, prevDropped
		wgHoldMu.Lock()
		wgHoldRows, wgSeatMeters, wgKeys = prevRows, prevMeters, prevKeys
		wgHoldMu.Unlock()
	})
	return calls
}

func freshPanelPeer(now time.Time) []sessioncount.Peer {
	return []sessioncount.Peer{{Key: publishKey, User: "alice", Address: "10.8.0.2", Cap: 1, Handshake: now.Unix(), RX: 4096, HaveRX: true, Endpoint: true}}
}

func publishedFor(t *testing.T, slots []sessioncount.Peer) (int, int) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "live")
	if err := sessioncount.WriteLive(dir, slots); err != nil {
		t.Fatal(err)
	}
	rememberWireGuard(slots, "")
	wgHoldMu.Lock()
	rows := 0
	for _, row := range wgHoldRows {
		if row.Subject == "alice" {
			rows++
		}
	}
	wgHoldMu.Unlock()
	return countDir(filepath.Join(dir, "alice")), rows
}

func TestAPanelWireGuardPeerRefusedAHoldIsNotPublishedAsASeat(t *testing.T) {
	calls := seatAnswers(t, 1)
	now := time.Now()
	open, stop, slots := assignWireGuard(now, 1, 1, freshPanelPeer(now), map[string]int{})
	live, rows := publishedFor(t, slots)
	if live != 0 || rows != 0 {
		t.Fatalf("a refused peer was published as live (live files %d, session rows %d)", live, rows)
	}
	if len(slots) != 0 {
		t.Fatalf("a peer the panel refused stayed in the seat list: %v", slots)
	}
	if len(open) != 0 || len(stop) != 1 || stop[0].Key != publishKey {
		t.Fatalf("a refused peer was not stopped (open %d, stop %d)", len(open), len(stop))
	}
	id := sessionview.WireGuardID(publishKey)
	if len(*calls) != 2 || (*calls)[0] != "hold alice "+id || (*calls)[1] != "drop alice "+id {
		t.Fatalf("seat calls were %v", *calls)
	}
}

func TestAPanelWireGuardPeerGrantedAHoldIsPublishedControl(t *testing.T) {
	seatAnswers(t, 0)
	now := time.Now()
	open, stop, slots := assignWireGuard(now, 1, 1, freshPanelPeer(now), map[string]int{})
	if len(slots) != 1 || len(open) != 1 || len(stop) != 0 {
		t.Fatalf("control: a granted peer was not seated (open %d, stop %d, slots %d)", len(open), len(stop), len(slots))
	}
	if live, rows := publishedFor(t, slots); live != 1 || rows != 1 {
		t.Fatalf("control: a granted peer was not published (live files %d, session rows %d)", live, rows)
	}
}

func TestAPanelWireGuardPeerOverItsLocalCapIsNotPublished(t *testing.T) {
	calls := seatAnswers(t, 0)
	now := time.Now()
	_, stop, slots := assignWireGuard(now, 1, 1, freshPanelPeer(now), map[string]int{"alice": 1})
	if len(slots) != 0 || len(stop) != 1 {
		t.Fatalf("a peer with no local room was seated (stop %d, slots %d)", len(stop), len(slots))
	}
	for _, call := range *calls {
		if call[:4] == "hold" {
			t.Fatalf("a peer with no local room asked the panel for a seat: %v", *calls)
		}
	}
}

func TestGrantedSlotsDropEveryStoppedPeer(t *testing.T) {
	a := sessioncount.Peer{Key: "a"}
	b := sessioncount.Peer{Key: "b"}
	got := grantedSlots([]sessioncount.Peer{a, b}, []sessioncount.Peer{b, {Key: "c"}})
	if len(got) != 1 || got[0].Key != "a" {
		t.Fatalf("granted slots were %v", got)
	}
}
