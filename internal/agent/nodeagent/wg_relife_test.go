package nodeagent

import "testing"

func relifeFold(t *testing.T, session, life string) int64 {
	t.Helper()
	l := foldUsageAt(usageLedger{Users: map[string]userMeter{}}, []counterSample{{User: "ann", Session: session, Upload: 1000, Download: 0}}, 100)
	l = foldUsageAt(l, []counterSample{{User: "ann", Session: session, Upload: 1500, Download: 0, Life: life}}, 102)
	return l.Users["ann"].Upload
}

func TestAReaddedPeerCountsItsWholeNewCounter(t *testing.T) {
	if got := relifeFold(t, "wireguard:k1", "re1"); got != 2500 {
		t.Fatalf("a re-added WireGuard peer whose counter passed the old value counted %d, want 2500", got)
	}
}

func TestSamePeerLifeControlCountsOnlyGrowth(t *testing.T) {
	if got := relifeFold(t, "wireguard:k1", ""); got != 1500 {
		t.Fatalf("control: an unchanged peer counted %d, want 1500", got)
	}
	if got := relifeFold(t, "l2tp:42", "123"); got != 1500 {
		t.Fatalf("control: an L2TP session whose life first became known counted %d, want 1500", got)
	}
}

func TestPeerRemovalGivesANewLife(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	before := wirePeerLife(key)
	if _, ok := wireGuardPeerArgs("apnode0", key, "10.66.0.2", true, true, "10.66.0.2/32"); !ok {
		t.Fatal("remove args refused")
	}
	if after := wirePeerLife(key); after == "" || after == before {
		t.Fatal("removing a peer did not start a new counter life")
	}
	if _, ok := wireGuardPeerArgs("apnode0", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=", "10.66.0.3", false, false, ""); !ok || wirePeerLife("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=") != "" {
		t.Fatal("control: adding a peer changed its life")
	}
}
