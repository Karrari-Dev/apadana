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

func twoDevicePasses(t *testing.T, cap int) map[string]bool {
	t.Helper()
	r := newStallRig(t)
	r.full(t, rigChange(rigBase(), "alice", func(a *desiredAccount) {
		a.MaxConnections = cap
		a.WireGuardProfiles = 2
	}))
	if err := os.WriteFile(filepath.Join(stateDir, "account-cap", "alice"), []byte(strconv.Itoa(cap)+"\n0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	peers, err := loadPeers()
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	address := map[string]string{}
	for _, p := range peers {
		if p.User == "alice" {
			keys = append(keys, p.Public)
			address[p.Public] = p.Address
		}
	}
	if len(keys) != 2 {
		t.Fatalf("alice has %d devices, want 2", len(keys))
	}
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(r.root, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("fresh", strings.Join(keys, "\n")+"\n")
	write("hs", strconv.FormatInt(time.Now().Unix(), 10))
	write("rx", "4096")
	r.clearExecs()
	for i := 0; i < 4; i++ {
		enforceWireGuard(context.Background())
		time.Sleep(time.Second)
	}
	held := map[string]bool{}
	for _, line := range r.execs(t) {
		for _, k := range keys {
			if strings.Contains(line, k) && strings.Contains(line, "remove") {
				t.Fatalf("a capped device was removed instead of held: %s", line)
			}
		}
	}
	kernel := kernelKeys(t, r)
	for _, k := range keys {
		switch kernel[k] {
		case "(none)":
			held[k] = true
		case address[k] + "/32":
		default:
			t.Fatalf("device %s has allowed-ips %q", k, kernel[k])
		}
	}
	return held
}

func TestASecondDeviceHandshakeIsRefusedOnAStrictCapOne(t *testing.T) {
	if removed := twoDevicePasses(t, 1); len(removed) != 1 {
		t.Fatalf("a strict cap-1 user with two live devices had %d devices stopped, want 1", len(removed))
	}
}

func TestTwoDevicesUnderACapOfTwoControl(t *testing.T) {
	if removed := twoDevicePasses(t, 2); len(removed) != 0 {
		t.Fatalf("control: a cap-2 user's two devices had %d stopped", len(removed))
	}
}
