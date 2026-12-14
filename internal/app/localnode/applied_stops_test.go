package localnode

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppliedStopStaysUntilTheLineLeaves(t *testing.T) {
	if _, ok := stopLineKey("wireguard not-hex"); ok {
		t.Fatal("a non-hex session was stored")
	}
	if _, ok := stopLineKey("other abc"); ok {
		t.Fatal("an unknown protocol was stored")
	}
	if _, ok := stopLineKey("wireguard abc"); ok {
		t.Fatal("a disconnect without its stamp was stored")
	}
	key, ok := stopLineKey("wireguard abc  1888f2a1c0e0b000")
	if !ok || key != "wireguard abc 1888f2a1c0e0b000" {
		t.Fatal("a wireguard disconnect was dropped")
	}
	again := "wireguard abc 1888f2a1c0e0c000"
	applied := map[string]bool{key: true, "wireguard def 1888f2a1c0e0b000": true}
	pruneAppliedStops(applied, "wireguard abc 1888f2a1c0e0b000\n"+again+"\nopenvpn 1 1888f2a1c0e0b000\n")
	if !applied[key] || applied[again] || applied["wireguard def 1888f2a1c0e0b000"] {
		t.Fatal("the ledger did not follow the stop file")
	}
	pruneAppliedStops(applied, "")
	if len(applied) != 0 {
		t.Fatal("a cleared stop file left a disconnect")
	}
}

func TestAppliedStopsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	applied := map[string]bool{"wireguard abc 1888f2a1c0e0b000": true, "nope": true}
	saveAppliedStops(dir, applied)
	loaded := loadAppliedStops(dir)
	if len(loaded) != 1 || !loaded["wireguard abc 1888f2a1c0e0b000"] {
		t.Fatal("the disconnect ledger did not round-trip")
	}
	if _, ok := appliedStopsPath("relative"); ok {
		t.Fatal("a relative directory was accepted")
	}
	info, err := os.Lstat(filepath.Join(dir, "applied-stops"))
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("the disconnect ledger was not a regular file")
	}
}
