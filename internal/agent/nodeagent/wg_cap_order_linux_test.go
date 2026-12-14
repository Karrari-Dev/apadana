package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func setFresh(t *testing.T, r *syncRig, public string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.root, "fresh"), []byte(public+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func clearFresh(t *testing.T, r *syncRig) {
	t.Helper()
	if err := os.Remove(filepath.Join(r.root, "fresh")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func reportedUsers(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, row := range liveWireGuard(newToolReads()) {
		out[row.Username] = true
	}
	return out
}

func TestAFreshPeerOverCapIsWithheldBeforeItsFirstHandshake(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	alice := rigPeerOf(t, "alice")
	if kernelKeys(t, r)[alice.Public] != "(none)" {
		t.Fatal("a new capped peer was given its address before any seat")
	}
	setAliceCap(t, 1)
	seatAnswer(t, 1)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" {
		t.Fatal("a quiet peer over its cap was not held behind an empty allowed-ips")
	}
	setFresh(t, r, alice.Public)
	if reportedUsers(t)["alice"] {
		t.Fatal("the withheld peer was reported as a live session")
	}
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" || wireGuardSeated(mustKey(t, alice.Public)) {
		t.Fatal("the withheld peer got its address or a seat on its first handshake")
	}
}

func TestAFreshPeerUnderCapStaysOpenControl(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	seatAnswer(t, 0)
	alice := rigPeerOf(t, "alice")
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" || wireGuardBlocked(mustKey(t, alice.Public)) {
		t.Fatal("control: a quiet capped peer was not held open for its handshake")
	}
	setFresh(t, r, alice.Public)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" {
		t.Fatal("control: a seated peer with room did not get its address")
	}
	if !reportedUsers(t)["alice"] {
		t.Fatal("control: a seated peer was not reported")
	}
}

func TestAPeerWithAPriorSeatYieldsToAnOlderOpenVPNHolder(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	seatAnswer(t, 0)
	alice := rigPeerOf(t, "alice")
	setFresh(t, r, alice.Public)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" || !reportedUsers(t)["alice"] {
		t.Fatal("the earlier control session did not get its seat")
	}
	clearFresh(t, r)
	setAliceCap(t, 1)
	seatAnswer(t, 1)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" {
		t.Fatal("the quiet peer kept its address after an older OpenVPN holder took the only seat")
	}
	setFresh(t, r, alice.Public)
	if reportedUsers(t)["alice"] {
		t.Fatal("the newer WireGuard reconnect was reported live, so other nodes would trim the older holder")
	}
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != "(none)" {
		t.Fatal("the newer WireGuard reconnect was let in over the older holder")
	}
}

func TestAnUnseatedCappedPeerIsNotReportedLive(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	alice := rigPeerOf(t, "alice")
	setFresh(t, r, alice.Public)
	if reportedUsers(t)["alice"] {
		t.Fatal("a capped peer with no seat on this node was reported live")
	}
	seatAnswer(t, 0)
	enforceWireGuard(context.Background())
	if !reportedUsers(t)["alice"] {
		t.Fatal("control: the same peer was not reported once it held a seat")
	}
}
