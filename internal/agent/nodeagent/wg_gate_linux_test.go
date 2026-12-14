package nodeagent

import (
	"context"
	"strings"
	"testing"

	"apadana.local/apadana/internal/protocols/sessioncount"
)

func TestAFreshPeerOverCapWithAStaleCapFileStaysGatedWhenThePanelRefuses(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	alice := rigPeerOf(t, "alice")
	key := mustKey(t, alice.Public)
	var seen []string
	wireSeatReserve = func(context.Context, string, string) int {
		seen = append(seen, kernelKeys(t, r)[alice.Public])
		return 1
	}
	setFresh(t, r, alice.Public)
	for pass := 1; pass <= 3; pass++ {
		enforceWireGuard(context.Background())
		if kernelKeys(t, r)[alice.Public] != "(none)" {
			t.Fatalf("pass %d: a refused peer got allowed-ips %q", pass, kernelKeys(t, r)[alice.Public])
		}
		if wireGuardSeated(key) {
			t.Fatalf("pass %d: a refused peer was marked seated", pass)
		}
		if rows := liveWireGuard(newToolReads()); len(rows) != 0 {
			t.Fatalf("pass %d: a refused peer was reported live", pass)
		}
	}
	if len(seen) == 0 {
		t.Fatal("the panel was never asked for a seat on a fresh handshake")
	}
	for _, have := range seen {
		if have != "(none)" {
			t.Fatalf("the peer had allowed-ips %q while its seat was being asked for", have)
		}
	}
}

func TestAFreshPeerWithRoomGetsItsAddressOnlyAfterTheSeat(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	alice := rigPeerOf(t, "alice")
	key := mustKey(t, alice.Public)
	var seen []string
	wireSeatReserve = func(context.Context, string, string) int {
		seen = append(seen, kernelKeys(t, r)[alice.Public])
		return 0
	}
	setFresh(t, r, alice.Public)
	enforceWireGuard(context.Background())
	if len(seen) != 1 || seen[0] != "(none)" {
		t.Fatalf("the seat was not asked for before the address was set (%v)", seen)
	}
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" || !wireGuardSeated(key) || !reportedUsers(t)["alice"] {
		t.Fatal("a granted seat did not give the peer its address, its seat and its live report")
	}
	clearFresh(t, r)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" || wireGuardSeated(key) {
		t.Fatal("a seated peer whose handshake went stale kept its address or its seat")
	}
}

func TestAnUncappedPeerGetsItsAddressWithoutASeat(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, uncappedAlice())
	alice := rigPeerOf(t, "alice")
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" {
		t.Fatalf("an uncapped peer started with allowed-ips %q", kernelKeys(t, r)[alice.Public])
	}
	calls := 0
	wireSeatReserve = func(context.Context, string, string) int {
		calls++
		return 0
	}
	for pass := 0; pass < 3; pass++ {
		enforceWireGuard(context.Background())
	}
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" || calls != 0 {
		t.Fatalf("an uncapped quiet peer lost its address (%q) or asked for a seat (%d)", kernelKeys(t, r)[alice.Public], calls)
	}
}

func TestAClosedOrWireGuardlessUserHasItsPeerRemoved(t *testing.T) {
	cases := map[string]func(*desiredAccount){
		"disabled":  func(a *desiredAccount) { a.Open = false },
		"expired":   func(a *desiredAccount) { a.ExpiryUnix = 1 },
		"no volume": func(a *desiredAccount) { a.VolumeRemaining = 0 },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			r := newBlockRig(t)
			r.full(t, blockRigAccounts(0))
			alice := rigPeerOf(t, "alice")
			setFresh(t, r, alice.Public)
			enforceWireGuard(context.Background())
			if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" {
				t.Fatal("control: the open peer did not get its seat")
			}
			r.clearExecs()
			r.full(t, rigChange(blockRigAccounts(0), "alice", edit))
			enforceWireGuard(context.Background())
			if _, ok := kernelKeys(t, r)[alice.Public]; ok {
				t.Fatal("a closed user's peer stayed on the interface")
			}
			removed := false
			for _, line := range r.execs(t) {
				if strings.Contains(line, alice.Public) && strings.Contains(line, "remove") {
					removed = true
				}
			}
			if !removed {
				t.Fatal("a closed user's peer was not removed")
			}
		})
	}
	t.Run("wireguard dropped", func(t *testing.T) {
		r := newBlockRig(t)
		r.full(t, blockRigAccounts(0))
		alice := rigPeerOf(t, "alice")
		r.full(t, rigChange(blockRigAccounts(0), "alice", func(a *desiredAccount) {
			a.Protocols = []string{"openvpn"}
		}))
		enforceWireGuard(context.Background())
		if _, ok := kernelKeys(t, r)[alice.Public]; ok {
			t.Fatal("a user without WireGuard kept a peer on the interface")
		}
	})
	t.Run("deleted", func(t *testing.T) {
		r := newBlockRig(t)
		r.full(t, blockRigAccounts(0))
		alice := rigPeerOf(t, "alice")
		r.full(t, rigChange(blockRigAccounts(0), "alice", nil))
		enforceWireGuard(context.Background())
		if _, ok := kernelKeys(t, r)[alice.Public]; ok {
			t.Fatal("a deleted user kept a peer on the interface")
		}
	})
}

func TestRecentBytesStayRecentForTwiceTheReleaseWindow(t *testing.T) {
	prev := wireRX
	t.Cleanup(func() { wireRX = prev })
	wireRX = map[string]wireRXMark{}
	rows := []sessioncount.Peer{{Key: "k", RX: 100}}
	if !noteWireRX(rows, 1000)["k"] {
		t.Fatal("the first bytes were not recent")
	}
	if !noteWireRX(rows, 1019)["k"] {
		t.Fatal("bytes from 19 seconds ago were not recent")
	}
	if noteWireRX(rows, 1020)["k"] {
		t.Fatal("bytes from 20 seconds ago were still recent")
	}
	rows[0].RX = 200
	if !noteWireRX(rows, 1021)["k"] {
		t.Fatal("new bytes were not recent")
	}
	if noteWireRX([]sessioncount.Peer{{Key: "z"}}, 1022)["z"] {
		t.Fatal("a peer that never received bytes was recent")
	}
	if _, kept := wireRX["k"]; kept {
		t.Fatal("a peer that left the list kept its byte mark")
	}
}

func TestACapAddedToAnOpenPeerGatesItUntilItHasASeat(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, uncappedAlice())
	alice := rigPeerOf(t, "alice")
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" {
		t.Fatal("control: the uncapped peer did not start with its address")
	}
	r.full(t, blockRigAccounts(0))
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" {
		t.Fatalf("a quiet peer that became capped kept allowed-ips %q", kernelKeys(t, r)[alice.Public])
	}
}

func TestAnAccountSyncLeavesACappedPeersGateToEnforcement(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	alice := rigPeerOf(t, "alice")
	setFresh(t, r, alice.Public)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" {
		t.Fatal("control: the handshaking peer did not get its seat")
	}
	clearWireGuardUser("alice", []wirePeer{alice})
	r.clearExecs()
	r.full(t, blockRigAccounts(0))
	for _, line := range r.execs(t) {
		if strings.Contains(line, alice.Public) && strings.Contains(line, "allowed-ips") && !strings.Contains(line, "show") {
			t.Fatalf("the account sync wrote a capped peer's allowed-ips: %s", line)
		}
	}
}
