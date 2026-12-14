//go:build linux

package localnode

import (
	"testing"

	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
)

func TestSameBootRestartAcceptsAReservedPeerWithoutCounters(t *testing.T) {
	key := [32]byte{7}
	observed := map[[32]byte]wgnative.PeerCounters{key: {ReceiveBytes: 10, TransmitBytes: 20}}
	reserved := journal.NativeRecoverySnapshot{Resources: []wgepoch.Resource{{PublicKey: key, PeerState: "reserved"}}}
	if err := checkSameBootCounters(reserved, observed); err != nil {
		t.Fatal("a peer still being provisioned stopped the restart")
	}
	active := journal.NativeRecoverySnapshot{Resources: []wgepoch.Resource{{PublicKey: key, PeerState: "active"}}}
	if err := checkSameBootCounters(active, observed); err != ErrInterface {
		t.Fatal("an active peer without counters was accepted")
	}
	if err := checkSameBootCounters(journal.NativeRecoverySnapshot{}, observed); err != ErrInterface {
		t.Fatal("a peer this interface never owned was accepted")
	}
}
