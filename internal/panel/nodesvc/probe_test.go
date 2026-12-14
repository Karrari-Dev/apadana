package nodesvc

import (
	"testing"
	"time"
)

func TestProbeKeepsANewNodeAndCutsOnlyAReachedPeer(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	fresh := ProbeInput{Allowed: true, CreatedAt: now}
	stayed := NextProbe(fresh, false, now.Add(30*time.Second), false)
	if !stayed.Allowed || stayed.FailStreak != 0 {
		t.Fatal("a new node was disconnected during the grace period")
	}
	old := ProbeInput{Allowed: true, CreatedAt: now.Add(-ProbeGrace - time.Second)}
	once := NextProbe(old, false, now, false)
	twice := NextProbe(once, false, now, false)
	third := NextProbe(twice, false, now, false)
	if !once.Allowed || !twice.Allowed || third.Allowed || third.FailStreak != ProbeFailLimit {
		t.Fatal("one missed probe disconnected the node")
	}
	back := NextProbe(third, true, now, false)
	if back.Allowed {
		t.Fatal("one success reopened a denied node")
	}
	back = NextProbe(back, true, now, false)
	if !back.Allowed {
		t.Fatal("two successes left the node denied")
	}
}

func TestProbeDoesNotCutWhenThePanelReachesNobody(t *testing.T) {
	if !EgressFault([]bool{false, false}) || !EgressFault([]bool{false}) {
		t.Fatal("a panel that reaches no node was treated as a dead node")
	}
	if EgressFault([]bool{false, true}) || EgressFault(nil) {
		t.Fatal("a reachable node was ignored")
	}
	now := time.Unix(1_000_000, 0)
	old := ProbeInput{Allowed: true, FailStreak: 2, CreatedAt: now.Add(-time.Hour)}
	kept := NextProbe(old, false, now, true)
	if !kept.Allowed || kept.FailStreak != 0 {
		t.Fatal("a total outage disconnected users")
	}
}
