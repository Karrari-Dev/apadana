package localnode

import (
	"testing"
	"time"
)

func TestAbsentPeerIsAskedBackOnlyWhenAFresherMapStillListsIt(t *testing.T) {
	t0 := time.Unix(1800000000, 0)
	before := map[string]time.Time{}
	absent := map[string]time.Time{}
	if stillListed(before, absent, "k", t0) {
		t.Fatal("first absence asked a restore")
	}
	before, absent = absent, map[string]time.Time{}
	if stillListed(before, absent, "k", t0) {
		t.Fatal("same stale map asked a restore")
	}
	before, absent = absent, map[string]time.Time{}
	if !stillListed(before, absent, "k", t0.Add(5*time.Second)) {
		t.Fatal("fresher map that still lists the peer did not ask")
	}
	if absent["k"] != t0 {
		t.Fatal("first absence time lost")
	}
	unknown := map[string]time.Time{}
	if stillListed(map[string]time.Time{"z": {}}, unknown, "z", t0) || stillListed(map[string]time.Time{}, unknown, "y", time.Time{}) {
		t.Fatal("an unknown publish time asked a restore")
	}
}
