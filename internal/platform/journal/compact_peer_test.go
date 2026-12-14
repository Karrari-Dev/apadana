package journal

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

func runPeerGenerations(t *testing.T, gens int, compact bool) (*Store, command.Command, int) {
	t.Helper()
	s, ctx := openTest(t, privateTempDir(t)), context.Background()
	base := peerCommand(t)
	if _, err := s.db.Exec(`INSERT INTO native_epochs VALUES('e0e0e0e0-e0e0-40e0-80e0-e0e0e0e0e0e0','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',x'01');INSERT INTO native_epoch_current VALUES('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','e0e0e0e0-e0e0-40e0-80e0-e0e0e0e0e0e0')`); err != nil {
		t.Fatal(err)
	}
	var first command.Command
	most := 0
	revision := int64(0)
	for g := 1; g <= gens; g++ {
		key := [32]byte{byte(g), 99}
		c := base
		revision++
		c.ID = fmt.Sprintf("c0c0c0c0-c0c0-40c0-80c0-%012d", revision)
		c.Generation = int64(g)
		c.Revision = revision
		c = changePeer(t, c, "public_key", base64.StdEncoding.EncodeToString(key[:]))
		c = changePeer(t, c, "address_ipv4", fmt.Sprintf("10.33.0.%d/32", 10+g))
		requirePeerReserved(t, s, c)
		requirePeerComplete(t, s, c)
		if g == 1 {
			first = c
		}
		remove := c
		revision++
		remove.ID = fmt.Sprintf("c0c0c0c0-c0c0-40c0-80c0-%012d", revision)
		remove.Revision = revision
		remove.Operation = "remove"
		remove = changePeer(t, remove, "preshared_key_ref", nil)
		requirePeerReserved(t, s, remove)
		requirePeerComplete(t, s, remove)
		if compact {
			if _, err := s.Compact(ctx, time.Now().Add(time.Second), 100); err != nil {
				t.Fatal(err)
			}
		}
		most = max(most, journalCount(t, s, "peer_bindings"))
	}
	return s, first, most
}

func TestCompactBoundsRetiredPeerGenerations(t *testing.T) {
	s, first, most := runPeerGenerations(t, 12, true)
	if most > 2 {
		t.Fatalf("retired peer generations grew to %d with compaction", most)
	}
	if n := journalCount(t, s, "native_epoch_peers"); n > 2 {
		t.Fatalf("%d native epoch peer rows remain", n)
	}
	bindings := journalCount(t, s, "peer_bindings")
	if _, err := s.ReservePeer(context.Background(), first, peerIdentity); err == nil {
		t.Fatal("a compacted generation-1 command was accepted again")
	}
	if journalCount(t, s, "peer_bindings") != bindings {
		t.Fatal("a refused replay created a peer binding")
	}
}

func TestNoCompactionControlKeepsEveryPeerGeneration(t *testing.T) {
	s, _, most := runPeerGenerations(t, 12, false)
	if most != 12 || journalCount(t, s, "native_epoch_peers") != 12 {
		t.Fatalf("control: %d peer generations and %d epoch rows, expected 12", most, journalCount(t, s, "native_epoch_peers"))
	}
}
