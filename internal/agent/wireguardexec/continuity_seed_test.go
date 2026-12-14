package wireguardexec

import (
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestSeededContinuityResumesFromTheLastDurableCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "continuity.json")
	other := newCounterContinuity(path)
	if _, err := other.apply("wg9", []wgnative.PeerCounters{{PublicKey: [32]byte{9}, ReceiveBytes: 5, TransmitBytes: 6}}, map[[32]byte]string{{9}: "other"}); err != nil {
		t.Fatal(err)
	}
	key := [32]byte{1}
	if err := SeedCounterContinuity(path, "wg0", []ResumedCounter{{PublicKey: key, Lifetime: "life", UploadBytes: 150, DownloadBytes: 260}}); err != nil {
		t.Fatal(err)
	}
	c := newCounterContinuity(path)
	got, err := c.apply("wg0", []wgnative.PeerCounters{{PublicKey: key, ReceiveBytes: 10, TransmitBytes: 20}}, map[[32]byte]string{key: "life"})
	if err != nil || len(got) != 1 || got[0].ReceiveBytes != 160 || got[0].TransmitBytes != 280 {
		t.Fatalf("resumed counters %+v %v", got, err)
	}
	if again, err := c.apply("wg9", []wgnative.PeerCounters{{PublicKey: [32]byte{9}, ReceiveBytes: 7, TransmitBytes: 8}}, map[[32]byte]string{{9}: "other"}); err != nil || again[0].ReceiveBytes != 7 {
		t.Fatal("seeding one interface changed another")
	}
}
