package wireguardexec

import (
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestCounterContinuitySurvivesPeerReAddAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "continuity.json")
	c := newCounterContinuity(path)
	key := [32]byte{7}
	lifetime := "life-a"
	read := func(rx, tx uint64) wgnative.PeerCounters {
		out, err := c.apply("wg0", []wgnative.PeerCounters{{PublicKey: key, ReceiveBytes: rx, TransmitBytes: tx}}, map[[32]byte]string{key: lifetime})
		if err != nil || len(out) != 1 {
			t.Fatal(err)
		}
		return out[0]
	}
	read(100, 5000)
	if v := read(10, 200); v.ReceiveBytes != 110 || v.TransmitBytes != 5200 {
		t.Fatalf("re-added peer counted %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
	c = newCounterContinuity(path)
	if v := read(20, 300); v.ReceiveBytes != 120 || v.TransmitBytes != 5300 {
		t.Fatalf("restart lost continuity %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
	c = newCounterContinuity(path)
	if v := read(5, 50); v.ReceiveBytes != 125 || v.TransmitBytes != 5350 {
		t.Fatalf("reset after restart counted %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
}

func TestCounterContinuityStartsAtZeroForANewLifetime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "continuity.json")
	c := newCounterContinuity(path)
	key := [32]byte{9}
	read := func(lifetime string, rx, tx uint64) wgnative.PeerCounters {
		out, err := c.apply("wg0", []wgnative.PeerCounters{{PublicKey: key, ReceiveBytes: rx, TransmitBytes: tx}}, map[[32]byte]string{key: lifetime})
		if err != nil || len(out) != 1 {
			t.Fatal(err)
		}
		return out[0]
	}
	read("life-a", 4000, 9000)
	if v := read("life-a", 100, 100); v.ReceiveBytes != 4100 || v.TransmitBytes != 9100 {
		t.Fatalf("kick in one lifetime counted %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
	if v := read("life-b", 30, 70); v.ReceiveBytes != 30 || v.TransmitBytes != 70 {
		t.Fatalf("new lifetime carried the old total: %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
	c = newCounterContinuity(path)
	if v := read("life-b", 40, 80); v.ReceiveBytes != 40 || v.TransmitBytes != 80 {
		t.Fatalf("restart changed the new lifetime: %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
	if v := read("life-b", 5, 5); v.ReceiveBytes != 45 || v.TransmitBytes != 85 {
		t.Fatalf("re-add in the new lifetime counted %d/%d", v.ReceiveBytes, v.TransmitBytes)
	}
}
