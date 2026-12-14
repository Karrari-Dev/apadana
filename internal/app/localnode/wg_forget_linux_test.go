package localnode

import (
	"testing"

	"apadana.local/apadana/internal/protocols/sessioncount"
)

func TestDeletedPeerLeavesNoQuietDrop(t *testing.T) {
	t.Cleanup(func() { quietDropped = map[string]bool{} })
	quietDropped = map[string]bool{"listed": true, "dumped": true, "gone": true}
	forgetGoneWireGuard([]sessioncount.Peer{{Key: "listed", User: "alice"}}, map[string]sessioncount.Sample{"dumped": {}})
	if !quietDropped["listed"] || !quietDropped["dumped"] {
		t.Fatal("a peer still in the list or on the interface lost its state")
	}
	if quietDropped["gone"] {
		t.Fatal("a deleted peer kept its state")
	}
}
