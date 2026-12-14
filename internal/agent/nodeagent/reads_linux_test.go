//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWireViewsFromOneDumpMatchWgOutput(t *testing.T) {
	dump := "cHJpdg==\tcHVi\t51820\toff\n" +
		"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\t(none)\t1.2.3.4:5000\t10.80.0.2/32\t1796940000\t1234\t5678\toff\n" +
		"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\t(none)\t(none)\t10.80.0.3/32,10.80.0.4/32\t0\t0\t0\t25\n" +
		"Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
	transfer := "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\t1234\t5678\n" +
		"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\t0\t0\n" +
		"Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=\t0\t0\n"
	allowed := "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\t10.80.0.2/32\n" +
		"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\t10.80.0.3/32 10.80.0.4/32\n" +
		"Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=\t(none)\n"
	if got := string(wireFromDump([]byte(dump), "transfer")); got != transfer {
		t.Fatalf("transfer view:\n%s", got)
	}
	if got := string(wireFromDump([]byte(dump), "allowed-ips")); got != allowed {
		t.Fatalf("allowed-ips view:\n%s", got)
	}
}

func TestScopedHeartbeatReadsMatchDirectReads(t *testing.T) {
	r, list := newRealRig(t, 12)
	_ = list
	direct, _ := readWireGuardCounters(nil)
	scoped, _ := readWireGuardCounters(newToolReads())
	if len(direct) == 0 || !reflect.DeepEqual(direct, scoped) {
		t.Fatalf("wireguard counters differ: %v vs %v", direct, scoped)
	}
	liveDirect, reliableDirect, _ := collectLiveWith(r.cfg, nil)
	liveScoped, reliableScoped, _ := collectLiveWith(r.cfg, newToolReads())
	if !reflect.DeepEqual(reliableDirect, reliableScoped) || len(liveDirect) != len(liveScoped) {
		t.Fatalf("live reports differ: %v vs %v", reliableDirect, reliableScoped)
	}
	reads := newToolReads()
	r.clearExecs()
	_, _ = reads.output(context.Background(), "occtl", "-n", "--json", "show", "users")
	_, _ = reads.output(context.Background(), "occtl", "-n", "--json", "show", "users")
	ciscoWrites.Add(1)
	_, _ = reads.output(context.Background(), "occtl", "-n", "--json", "show", "users")
	if n := len(r.execs(t)); n != 2 {
		t.Fatalf("occtl ran %d times, want 2 (one cached read, one after a disconnect)", n)
	}
}

func TestServerPublicIsCachedByPrivateKeyBytes(t *testing.T) {
	r := newSyncRig(t, "")
	ctx := context.Background()
	key := filepath.Join(stateDir, "wg.key")
	if err := os.WriteFile(key, []byte("first-private\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r.clearExecs()
	one, err := serverPublic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	two, _ := serverPublic(ctx)
	if one != two || len(r.execs(t)) != 1 {
		t.Fatalf("same private key ran wg pubkey %d times", len(r.execs(t)))
	}
	if err = os.WriteFile(key, []byte("second-private\n"), 0600); err != nil {
		t.Fatal(err)
	}
	three, _ := serverPublic(ctx)
	if three == one || len(r.execs(t)) != 2 {
		t.Fatal("a new private key did not refresh the public key")
	}
}

func TestRateCheckIsSharedWithinTheWindowAndRepairsAfterIt(t *testing.T) {
	r, list := newRealRig(t, 6)
	ctx := context.Background()
	enforcePass(ctx, 0)
	enforcePass(ctx, 0)
	classShows := func() int {
		n := 0
		for _, line := range r.execs(t) {
			if strings.HasPrefix(line, "tc class show") {
				n++
			}
		}
		return n
	}
	readyWindow = time.Hour
	defer func() { readyWindow = 1500 * time.Millisecond }()
	readyAt = time.Time{}
	r.clearExecs()
	_ = shapeHeld(ctx)
	first := classShows()
	r.clearExecs()
	applyFast(ctx, list)
	_ = shapeHeld(ctx)
	if first == 0 || classShows() != 0 {
		t.Fatalf("first check ran %d tc class show, repeats inside the window ran %d", first, classShows())
	}
	_ = os.WriteFile(filepath.Join(r.root, "tc"), nil, 0644)
	readyWindow = 0
	r.clearExecs()
	_ = shapeHeld(ctx)
	batches := 0
	for _, line := range r.execs(t) {
		if strings.HasPrefix(line, "tc -force -batch") || strings.HasPrefix(line, "tc -batch") {
			batches++
		}
	}
	if classShows() == 0 || batches == 0 {
		t.Fatal("after the window a lost tc class was not checked and repaired")
	}
}
