//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSteadyRatesAreCheckedOnlyOnRepairOrDeviceChange(t *testing.T) {
	r, _ := newRealRig(t, 6)
	ctx := context.Background()
	enforcePass(ctx, 0)
	enforcePass(ctx, 0)
	shapedMu.Lock()
	plan := append([]rateBinding(nil), shapedNow...)
	shapedMu.Unlock()
	if len(plan) == 0 {
		t.Fatal("no rate plan in the rig")
	}
	net := t.TempDir()
	index := func(dev, value string) {
		if err := os.MkdirAll(filepath.Join(net, dev), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(net, dev, "ifindex"), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i, item := range plan {
		index(item.Dev, "1"+strings.Repeat("0", i))
		index(ifbName(item.Dev), "2"+strings.Repeat("0", i))
	}
	oldRoot, oldWindow, oldRepair := rateNetRoot, readyWindow, repairEvery
	defer func() { rateNetRoot, readyWindow, repairEvery = oldRoot, oldWindow, oldRepair }()
	rateNetRoot, readyWindow, repairEvery = net, 0, time.Hour
	readyAt = time.Time{}
	classShows := func() int {
		n := 0
		for _, line := range r.execs(t) {
			if strings.HasPrefix(line, "tc class show") {
				n++
			}
		}
		return n
	}
	r.clearExecs()
	enforcePass(ctx, 0)
	first := classShows()
	r.clearExecs()
	for i := 0; i < 4; i++ {
		enforcePass(ctx, 0)
	}
	steady := classShows()
	r.clearExecs()
	index(plan[0].Dev, "99")
	enforcePass(ctx, 0)
	recreated := classShows()
	r.clearExecs()
	_ = os.WriteFile(filepath.Join(r.root, "tc"), nil, 0o644)
	repairEvery = 0
	enforcePass(ctx, 0)
	batches := 0
	for _, line := range r.execs(t) {
		if strings.HasPrefix(line, "tc -force -batch") || strings.HasPrefix(line, "tc -batch") {
			batches++
		}
	}
	repaired := classShows()
	t.Logf("tc class show: first pass %d, 4 steady passes %d, device recreated %d, repair pass %d (batches %d)", first, steady, recreated, repaired, batches)
	if first == 0 || steady != 0 || recreated == 0 || repaired == 0 || batches == 0 {
		t.Fatalf("first %d, steady %d, recreated %d, repaired %d, batches %d", first, steady, recreated, repaired, batches)
	}
}
