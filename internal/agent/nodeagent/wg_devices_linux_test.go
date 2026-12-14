package nodeagent

import (
	"encoding/json"
	"testing"
)

type rigPeer struct {
	User    string `json:"user"`
	Public  string `json:"public"`
	Address string `json:"address"`
}

func rigPeers(t *testing.T, r *syncRig) []rigPeer {
	t.Helper()
	var out []rigPeer
	if err := json.Unmarshal([]byte(r.snapshot(t)["state/peers.json"]), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNodeDevicesGrowOneToThreeAndShrinkBack(t *testing.T) {
	r := newSyncRig(t, "")
	r.full(t, []desiredAccount{rigAccount("ann", 1)})
	one := rigPeers(t, r)
	r.full(t, []desiredAccount{rigAccount("ann", 3)})
	three := rigPeers(t, r)
	if len(one) != 1 || len(three) != 3 || three[0] != one[0] {
		t.Fatalf("growing to three devices: %v -> %v", one, three)
	}
	if three[1].Public == three[0].Public || three[2].Address == three[1].Address {
		t.Fatal("devices share a key or address")
	}
	r.full(t, []desiredAccount{rigAccount("ann", 1)})
	if back := rigPeers(t, r); len(back) != 1 || back[0] != one[0] {
		t.Fatalf("shrinking to one device did not keep device 1: %v", back)
	}
}

func rigFiles(t *testing.T, r *syncRig) map[string]string {
	t.Helper()
	out := r.snapshot(t)
	delete(out, "#rates")
	return out
}

func TestNodeOneDeviceControlIsByteIdentical(t *testing.T) {
	r := newSyncRig(t, "")
	r.full(t, []desiredAccount{rigAccount("ann", 1)})
	before := rigFiles(t, r)
	r.full(t, []desiredAccount{rigAccount("ann", 1)})
	after := rigFiles(t, r)
	shrunk := newSyncRig(t, "")
	for _, n := range []int{1, 3, 1} {
		shrunk.full(t, []desiredAccount{rigAccount("ann", n)})
	}
	for name, got := range map[string]map[string]string{"repeat": after, "1->3->1": rigFiles(t, shrunk)} {
		for k := range mergeKeys(before, got) {
			if before[k] != got[k] {
				t.Errorf("%s: %s changed:\n%q\n%q", name, k, before[k], got[k])
			}
		}
	}
}
