package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const freshDump = `if [ "$3" = dump ]; then printf 'priv\tpub\t51820\toff\n'; now=$(date +%s); awk -F'\t' -v now="$now" -v f="$RIG/fresh" 'BEGIN{while((getline k < f)>0) fresh[k]=1} {h=0; e="(none)"; if($1 in fresh){h=now; e="203.0.113.9:4000"} print $1"\t(none)\t"e"\t"$2"\t"h"\t0\t0\toff"}' "$RIG/wg" 2>/dev/null; fi ;;`

func newBlockRig(t *testing.T) *syncRig {
	t.Helper()
	r := newSyncRig(t, "")
	old := `if [ "$3" = dump ]; then printf 'priv\tpub\t51820\toff\n'; awk -F'\t' '{print $1"\t(none)\t(none)\t"$2"\t0\t0\t0\toff"}' "$RIG/wg" 2>/dev/null; fi ;;`
	if !strings.Contains(fakeTool, old) {
		t.Fatal("rig dump line changed")
	}
	if err := os.WriteFile(filepath.Join(r.root, "bin", "wg"), []byte(strings.Replace(fakeTool, old, freshDump, 1)), 0o755); err != nil {
		t.Fatal(err)
	}
	seat := wireSeatReserve
	wireSeatReserve = func(context.Context, string, string) int { return 0 }
	t.Cleanup(func() { wireSeatReserve = seat })
	t.Cleanup(func() {
		wgHoldMu.Lock()
		wgHoldUntil = map[string]int64{}
		wgBlocked = map[string]bool{}
		wgSeated = map[string]bool{}
		wgHoldMu.Unlock()
	})
	return r
}

func blockRigAccounts(aliceElsewhere int) []desiredAccount {
	return rigChange(rigBase(), "alice", func(a *desiredAccount) {
		a.MaxConnections = 1
		a.SessionsElsewhere = aliceElsewhere
	})
}

func setAliceCap(t *testing.T, elsewhere int) {
	t.Helper()
	body := "1\n" + map[int]string{0: "0", 1: "1"}[elsewhere] + "\n"
	if err := os.WriteFile(filepath.Join(stateDir, "account-cap", "alice"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func kernelKeys(t *testing.T, r *syncRig) map[string]string {
	t.Helper()
	body, _ := os.ReadFile(filepath.Join(r.root, "wg"))
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) == 2 {
			out[parts[0]] = parts[1]
		}
	}
	return out
}

func rigPeerOf(t *testing.T, user string) wirePeer {
	t.Helper()
	peers, err := loadPeers()
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range peers {
		if peer.User == user {
			return peer
		}
	}
	t.Fatal("no peer for", user)
	return wirePeer{}
}

func gatedPeer(t *testing.T, r *syncRig, public string) bool {
	t.Helper()
	return kernelKeys(t, r)[public] == "(none)"
}

func TestACappedWireGuardPeerStaysOutUntilThereIsRoom(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, blockRigAccounts(1))
	setAliceCap(t, 1)
	alice := rigPeerOf(t, "alice")
	if err := os.WriteFile(filepath.Join(r.root, "fresh"), []byte(alice.Public+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := kernelKeys(t, r)
	if before[alice.Public] != "(none)" {
		t.Fatal("a peer over its cap was given its address")
	}
	enforceWireGuard(context.Background())
	if !gatedPeer(t, r, alice.Public) {
		t.Fatal("a peer over its cap was not held behind an empty allowed-ips")
	}
	for i := 0; i < 3; i++ {
		enforceWireGuard(context.Background())
		r.full(t, blockRigAccounts(1))
		setAliceCap(t, 1)
		enforceWireGuard(context.Background())
		now := kernelKeys(t, r)
		if now[alice.Public] != "(none)" {
			t.Fatalf("round %d: the held peer got an address while the user had no room", i+1)
		}
		for key, allowed := range before {
			if key != alice.Public && now[key] != allowed {
				t.Fatalf("round %d: another peer changed: %s", i+1, key)
			}
		}
	}
	for _, line := range r.execs(t) {
		if strings.Contains(line, alice.Public) && strings.Contains(line, "remove") {
			t.Fatal("a capped peer over its cap was removed instead of held")
		}
	}
	_ = os.Remove(filepath.Join(r.root, "fresh"))
	r.full(t, blockRigAccounts(0))
	setAliceCap(t, 0)
	enforceWireGuard(context.Background())
	if !gatedPeer(t, r, alice.Public) {
		t.Fatal("a quiet capped peer got its address before any seat")
	}
	setFresh(t, r, alice.Public)
	enforceWireGuard(context.Background())
	if kernelKeys(t, r)[alice.Public] != alice.Address+"/32" || !wireGuardSeated(mustKey(t, alice.Public)) {
		t.Fatal("the peer did not get its address once it handshook with room")
	}
}

func seatAnswer(t *testing.T, code int) {
	t.Helper()
	wireSeatReserve = func(context.Context, string, string) int { return code }
}

func freshAlicePasses(t *testing.T, code int) (bool, bool) {
	t.Helper()
	r := newBlockRig(t)
	r.full(t, rigBase())
	seatAnswer(t, code)
	alice := rigPeerOf(t, "alice")
	if err := os.WriteFile(filepath.Join(r.root, "fresh"), []byte(alice.Public+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := kernelKeys(t, r)
	kept := true
	for i := 0; i < 3; i++ {
		enforceWireGuard(context.Background())
		if kernelKeys(t, r)[alice.Public] == alice.Address+"/32" {
			continue
		}
		kept = false
	}
	for key, allowed := range before {
		if key != alice.Public && kernelKeys(t, r)[key] != allowed {
			t.Fatal("another peer changed", key)
		}
	}
	return kept, gatedPeer(t, r, alice.Public) && !wireGuardSeated(mustKey(t, alice.Public))
}

func TestAFreshWireGuardPeerPassesNoTrafficWhenTheSeatCallFails(t *testing.T) {
	for _, code := range []int{1, 2} {
		if kept, gated := freshAlicePasses(t, code); kept || !gated {
			t.Fatalf("seat answer %d: the peer kept its address (%t) or was not held unseated behind an empty allowed-ips (%t)", code, kept, gated)
		}
	}
}

func TestAFreshWireGuardPeerWithASeatStaysControl(t *testing.T) {
	if kept, gated := freshAlicePasses(t, 0); !kept || gated {
		t.Fatalf("control: a seated peer lost its address (%t) or was held (%t)", kept, gated)
	}
}

func uncappedAlice() []desiredAccount {
	return rigChange(rigBase(), "alice", func(a *desiredAccount) {
		a.MaxConnections = 0
	})
}

func TestABlockedPeerStaysBlockedWhileThePanelRefusesItsSeat(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, uncappedAlice())
	alice := rigPeerOf(t, "alice")
	key := mustKey(t, alice.Public)
	setWireGuardBlocked(key, true)
	if err := os.WriteFile(filepath.Join(r.root, "fresh"), []byte(alice.Public+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seatAnswer(t, 1)
	enforceWireGuard(context.Background())
	if !wireGuardBlocked(key) || kernelKeys(t, r)[alice.Public] == alice.Address+"/32" {
		t.Fatal("a blocked peer was reopened without a seat")
	}
	kernel, err := os.OpenFile(filepath.Join(r.root, "wg"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = kernel.WriteString(alice.Public + "\t" + alice.Address + "/32\n"); err != nil {
		t.Fatal(err)
	}
	if err = kernel.Close(); err != nil {
		t.Fatal(err)
	}
	seatAnswer(t, 0)
	enforceWireGuard(context.Background())
	if wireGuardBlocked(key) || !wireGuardSeated(key) {
		t.Fatal("control: a blocked peer with a seat stayed blocked")
	}
}

func TestAQuietBlockedPeerWithRoomComesBackWithoutAReservedSeat(t *testing.T) {
	r := newBlockRig(t)
	r.full(t, uncappedAlice())
	alice := rigPeerOf(t, "alice")
	key := mustKey(t, alice.Public)
	setWireGuardBlocked(key, true)
	calls := 0
	wireSeatReserve = func(context.Context, string, string) int {
		calls++
		return 0
	}
	enforceWireGuard(context.Background())
	if wireGuardBlocked(key) || kernelKeys(t, r)[alice.Public] != alice.Address+"/32" {
		t.Fatal("a quiet blocked peer with room was not put back")
	}
	if calls != 0 || wireGuardSeated(key) {
		t.Fatalf("a quiet blocked peer took a seat with no handshake (reserves %d, seated %t)", calls, wireGuardSeated(key))
	}
}

func mustKey(t *testing.T, public string) string {
	t.Helper()
	_, key, ok := wireGuardSessionID(public)
	if !ok {
		t.Fatal("bad key")
	}
	return key
}
