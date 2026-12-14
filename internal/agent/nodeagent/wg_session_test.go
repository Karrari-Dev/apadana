package nodeagent

import (
	"strings"
	"testing"
)

func TestWireGuardCapRemovesThePeer(t *testing.T) {
	args, ok := wireGuardPeerArgs("apnode0", "peerkey", "10.8.0.2", true, true, "10.8.0.2/32")
	if !ok || strings.Join(args, " ") != "set apnode0 peer peerkey remove" {
		t.Fatal("a full connection cap left the wireguard peer in place")
	}
	if _, ok = wireGuardPeerArgs("apnode0", "peerkey", "10.8.0.2", true, false, ""); ok {
		t.Fatal("a missing peer was removed again")
	}
	back, ok := wireGuardPeerArgs("apnode0", "peerkey", "10.8.0.2", false, false, "")
	if !ok || strings.Join(back, " ") != "set apnode0 peer peerkey allowed-ips 10.8.0.2/32" {
		t.Fatal("a freed seat did not restore the peer")
	}
	if _, ok = wireGuardPeerArgs("apnode0", "peerkey", "10.8.0.2", false, true, "10.8.0.2/32"); ok {
		t.Fatal("an already open peer was rewritten")
	}
}
