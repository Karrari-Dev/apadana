package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

const ghostOpenVPNStatus = "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n" +
	"CLIENT_LIST,alice,203.0.113.20:5000,10.77.50.2,,3,4,stamp,1700000000,alice,12,0\n"

func setAliceOpenVPN(t *testing.T, on bool) {
	t.Helper()
	path := filepath.Join(stateDir, "openvpn", "status.log")
	if !on {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(ghostOpenVPNStatus), 0o600); err != nil {
		t.Fatal(err)
	}
}

func countReserves(t *testing.T, r *syncRig, public string) (*[]string, *[]string) {
	t.Helper()
	calls := &[]string{}
	seen := &[]string{}
	wireSeatReserve = func(_ context.Context, user, instance string) int {
		*calls = append(*calls, user+" "+instance)
		*seen = append(*seen, kernelKeys(t, r)[public])
		return 0
	}
	return calls, seen
}

func ghostSeatPasses(t *testing.T, hold func(*testing.T, bool)) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	alice := rigPeerOf(t, "alice")
	key := mustKey(t, alice.Public)
	reserves, seen := countReserves(t, r, alice.Public)
	hold(t, true)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" {
		t.Fatal("a quiet peer could pass traffic while another session held the only seat")
	}
	hold(t, false)
	for pass := 1; pass <= 3; pass++ {
		enforceWireGuard(context.Background())
		if kernelKeys(t, r)[alice.Public] != "(none)" {
			t.Fatalf("pass %d: the quiet peer was not kept on the interface with an empty allowed-ips", pass)
		}
		if len(*reserves) != 0 {
			t.Fatalf("pass %d: a seat was reserved for a peer with no handshake: %v", pass, *reserves)
		}
		if wireGuardSeated(key) {
			t.Fatalf("pass %d: a peer with no handshake was marked seated", pass)
		}
		if rows := liveWireGuard(newToolReads()); len(rows) != 0 {
			t.Fatalf("pass %d: %d WireGuard sessions reported live with no handshake", pass, len(rows))
		}
	}
	setFresh(t, r, alice.Public)
	enforceWireGuard(context.Background())
	if len(*reserves) != 1 || !wireGuardSeated(key) {
		t.Fatalf("control: a real handshake did not take the seat (reserves %v, seated %t)", *reserves, wireGuardSeated(key))
	}
	if (*seen)[0] != "(none)" {
		t.Fatalf("the seat was asked for after the address was already set (%q)", (*seen)[0])
	}
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" || !reportedUsers(t)["alice"] {
		t.Fatal("control: the handshaking peer did not get its address or was not reported")
	}
}

func TestAQuietWithheldPeerGetsNoGhostSeatWhenALocalOpenVPNHolderLeaves(t *testing.T) {
	ghostSeatPasses(t, setAliceOpenVPN)
}

func TestAQuietWithheldPeerGetsNoGhostSeatWhenARemoteHolderLeaves(t *testing.T) {
	ghostSeatPasses(t, func(t *testing.T, on bool) {
		if on {
			setAliceCap(t, 1)
			return
		}
		setAliceCap(t, 0)
	})
}
