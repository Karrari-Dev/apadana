//go:build linux

package nodeagent

import "testing"

func TestWireGuardPeerStaysOffWhenTheUserLosesWireGuardOrIsGone(t *testing.T) {
	future := int64(4102444800)
	on := desiredAccount{Username: "u", Open: true, VolumeRemaining: 5, ExpiryUnix: future, Protocols: []string{"openvpn", "wireguard"}}
	off := on
	off.Protocols = []string{"openvpn"}
	for _, c := range []struct {
		known, ready bool
		account      desiredAccount
		shut         bool
	}{{true, true, on, false}, {true, true, off, true}, {false, true, desiredAccount{}, true}, {false, false, desiredAccount{}, false}} {
		if got := wireGuardShut(c.known, c.ready, c.account); got != c.shut {
			t.Fatalf("%+v -> %v", c, got)
		}
	}
}
