package nodeagent

import (
	"testing"

	"apadana.local/apadana/internal/protocols/sessioncount"
)

func TestARefusedWireGuardPeerIsNotReportedLive(t *testing.T) {
	seated := sessioncount.Peer{Key: "a", User: "alice"}
	refused := sessioncount.Peer{Key: "b", User: "bob"}
	live := liveSlots([]sessioncount.Peer{seated, refused}, []sessioncount.Peer{refused})
	if len(live) != 1 || live[0].Key != "a" {
		t.Fatalf("a peer the panel refused was written to the live list: %+v", live)
	}
}

func TestASeatedWireGuardPeerStaysLiveControl(t *testing.T) {
	seated := sessioncount.Peer{Key: "a", User: "alice"}
	other := sessioncount.Peer{Key: "c", User: "carol"}
	live := liveSlots([]sessioncount.Peer{seated, other}, nil)
	if len(live) != 2 {
		t.Fatalf("control: seated peers were dropped from the live list: %+v", live)
	}
}
