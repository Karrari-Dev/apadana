package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const stallDump = `if [ "$3" = dump ]; then printf 'priv\tpub\t51820\toff\n'; awk -F'\t' -v hs="$(cat "$RIG/hs" 2>/dev/null)" -v rx="$(cat "$RIG/rx" 2>/dev/null)" -v f="$RIG/fresh" 'BEGIN{while((getline k < f)>0) fresh[k]=1} {h=0; r=0; e="(none)"; if($1 in fresh){h=hs; r=rx; e="203.0.113.9:4000"} print $1"\t(none)\t"e"\t"$2"\t"h"\t"r"\t92\toff"}' "$RIG/wg" 2>/dev/null; fi ;;`

func newStallRig(t *testing.T) *syncRig {
	t.Helper()
	r := newBlockRig(t)
	body, err := os.ReadFile(filepath.Join(r.root, "bin", "wg"))
	if err != nil || !strings.Contains(string(body), freshDump) {
		t.Fatal("block rig dump line changed")
	}
	if err = os.WriteFile(filepath.Join(r.root, "bin", "wg"), []byte(strings.Replace(string(body), freshDump, stallDump, 1)), 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

func stallPasses(t *testing.T, r *syncRig, elsewhere int) (removed bool, lost bool, gated bool) {
	t.Helper()
	r.full(t, blockRigAccounts(elsewhere))
	setAliceCap(t, elsewhere)
	alice := rigPeerOf(t, "alice")
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(r.root, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("fresh", alice.Public+"\n")
	write("hs", strconv.FormatInt(time.Now().Unix(), 10))
	write("rx", "180")
	_, present := kernelKeys(t, r)[alice.Public]
	removed = !present
	gated = true
	r.clearExecs()
	deadline := time.Now().Add(sessionReleaseWindow())
	for time.Now().Before(deadline) {
		enforceWireGuard(context.Background())
		if have := kernelKeys(t, r)[alice.Public]; have != alice.Address+"/32" {
			lost = true
			gated = gated && have == "(none)"
		} else {
			gated = false
		}
		time.Sleep(time.Second)
	}
	for _, line := range r.execs(t) {
		if strings.Contains(line, alice.Public) && strings.Contains(line, "remove") {
			removed = true
		}
	}
	return removed, lost, gated
}

func sessionReleaseWindow() time.Duration { return 13 * time.Second }

func TestAFirstHandshakeWithNoDataKeepsThePeerAndItsAddress(t *testing.T) {
	if testing.Short() {
		t.Skip("real-time release window")
	}
	r := newStallRig(t)
	removed, lost, _ := stallPasses(t, r, 0)
	if removed || lost {
		t.Fatalf("a peer under its cap lost its session during the no-data window (removed=%t address lost=%t)", removed, lost)
	}
}

func TestAFullUserStallControlHoldsThePeer(t *testing.T) {
	if testing.Short() {
		t.Skip("real-time release window")
	}
	r := newStallRig(t)
	removed, lost, gated := stallPasses(t, r, 1)
	if removed || !lost || !gated {
		t.Fatalf("the control did not hold a peer with no room behind an empty allowed-ips (removed=%t address lost=%t gated=%t)", removed, lost, gated)
	}
}
