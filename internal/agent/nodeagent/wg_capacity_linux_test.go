package nodeagent

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/protocols/sessioncount"
)

func TestWireGuardCapacityRecoveryRetriesSameRecentHandshakeAfterCentralDenial(t *testing.T) {
	const now = 1000
	peer := sessioncount.Peer{Key: "waiting", User: "first", Cap: 1}
	peers := []sessioncount.Peer{peer}
	raw := map[string]sessioncount.Sample{peer.Key: {Handshake: now, Endpoint: true}}
	state := wireCapacityState{}
	state.recover(peers, nil, raw, nil, nil, now)
	state.remember(peers, nil, raw, nil, map[string]bool{peer.Key: true}, now)
	if _, retry := state.recover(peers, nil, raw, nil, nil, now+1); len(retry) != 0 {
		t.Fatal("retry ignored cooldown")
	}
	if slots, retry := state.recover(peers, nil, raw, nil, nil, now+3); len(slots) != 1 || !retry[peer.Key] {
		t.Fatal("recent denied handshake was not reconsidered")
	}
	state.remember(peers, nil, raw, nil, map[string]bool{peer.Key: true}, now+3)
	if slots, retry := state.recover(peers, nil, raw, nil, nil, now+17); len(slots) != 1 || !retry[peer.Key] {
		t.Fatal("central release after the live window stranded the waiting handshake")
	}
	if _, retry := state.recover(peers, nil, raw, nil, nil, now+36); len(retry) != 0 {
		t.Fatal("quiet handshake could still reclaim capacity")
	}
}

func TestWireGuardCapacityRecoveryRetriesFreshHandshakeWithRoomAlreadyFree(t *testing.T) {
	const now = 1000
	peer := sessioncount.Peer{Key: "waiting", User: "first", Cap: 1}
	peers := []sessioncount.Peer{peer}
	raw := map[string]sessioncount.Sample{peer.Key: {Handshake: now, Endpoint: true}}
	state := wireCapacityState{}
	state.recover(peers, nil, raw, nil, nil, now)
	state.remember(peers, nil, raw, nil, map[string]bool{peer.Key: true}, now)
	if _, retry := state.recover(peers, nil, raw, nil, nil, now+1); len(retry) != 0 {
		t.Fatal("old handshake retried")
	}
	raw[peer.Key] = sessioncount.Sample{Handshake: now + 2, Endpoint: true}
	if slots, retry := state.recover(peers, nil, raw, nil, nil, now+2); len(slots) != 1 || !retry[peer.Key] {
		t.Fatal("fresh handshake did not retry after capacity was freed")
	}
	if _, retry := state.recover(peers, nil, raw, nil, nil, now+3); len(retry) != 0 {
		t.Fatal("the same handshake retried again")
	}
}

func TestWireGuardCapacityGrowthRetriesOnlyEligibleWaitingPeers(t *testing.T) {
	const now = 1000
	peers := []sessioncount.Peer{
		{Key: "waiting", User: "first", Cap: 2},
		{Key: "same-user-stale", User: "first", Cap: 2},
		{Key: "blocked", User: "first", Cap: 2},
		{Key: "different-user", User: "second", Cap: 2},
	}
	raw := map[string]sessioncount.Sample{
		"waiting":         {Handshake: now - 60, Endpoint: true},
		"same-user-stale": {Handshake: now - sessioncount.FreshSeconds - 1, Endpoint: true},
		"blocked":         {Handshake: now - 60, Endpoint: true},
		"different-user":  {Handshake: now - 60, Endpoint: true},
	}
	blocked := map[string]bool{"blocked": true}
	others := map[string]int{"first": 2, "second": 2}
	state := wireCapacityState{}
	_, retry := state.recover(peers, nil, raw, others, blocked, now)
	if len(retry) != 0 {
		t.Fatal("first observation retried")
	}
	state.remember(peers, nil, raw, blocked, map[string]bool{"waiting": true, "different-user": true, "blocked": true, "same-user-stale": true}, now)
	if state.waiting["waiting"] != "first" || state.waiting["different-user"] != "second" || state.waiting["blocked"] != "" || state.waiting["same-user-stale"] != "" {
		t.Fatal("capacity observation mixed eligible and ineligible peers")
	}
	_, retry = state.recover(peers, nil, raw, others, blocked, now+1)
	if len(retry) != 0 {
		t.Fatal("unchanged room retried")
	}
	for i := range peers {
		if peers[i].User == "first" {
			peers[i].Cap = 3
		}
	}
	slots, retry := state.recover(peers, nil, raw, others, blocked, now+2)
	if len(slots) != 1 || slots[0].Key != "waiting" || slots[0].Handshake != raw["waiting"].Handshake || !retry["waiting"] || len(retry) != 1 {
		t.Fatal("capacity growth did not nominate the exact gated peer using its existing handshake")
	}
	_, retry = state.recover(peers, nil, raw, others, blocked, now+3)
	if len(retry) != 0 {
		t.Fatal("growth retried more than once")
	}
}

func TestWireGuardCapacityRecoveryNeverReplacesAnExistingSeat(t *testing.T) {
	const now = 1000
	state := wireCapacityState{}
	waiting := sessioncount.Peer{Key: "waiting", User: "first", Cap: 2}
	other := sessioncount.Peer{Key: "admitted", User: "first", Cap: 2, Handshake: now - 1}
	raw := map[string]sessioncount.Sample{
		waiting.Key: {Handshake: now - 20, Endpoint: true},
		other.Key:   {Handshake: other.Handshake, Endpoint: true},
	}
	others := map[string]int{"first": 2}
	state.recover([]sessioncount.Peer{waiting}, nil, raw, others, nil, now)
	state.remember([]sessioncount.Peer{waiting}, nil, raw, nil, map[string]bool{"waiting": true}, now)
	waiting.Cap, other.Cap = 3, 3
	slots, retry := state.recover([]sessioncount.Peer{waiting, other}, []sessioncount.Peer{other}, raw, others, nil, now+1)
	if len(retry) != 0 || len(slots) != 1 || slots[0].Key != other.Key {
		t.Fatal("recovery displaced an ordinary eligible seat")
	}
}

func TestWireGuardCapacityRecoveryStillNeedsASeatGrant(t *testing.T) {
	peer := sessioncount.Peer{Key: "waiting", User: "first"}
	calls := 0
	accept := func(p sessioncount.Peer) int {
		calls++
		if p != peer {
			t.Fatal("reserve attempted for a different peer")
		}
		return 1
	}
	if admitted := seatWireGuardCandidate(peer, true, true, accept); admitted || calls != 1 {
		t.Fatal("capacity retry bypassed central denial")
	}
	if admitted := seatWireGuardCandidate(peer, true, false, accept); admitted || calls != 1 {
		t.Fatal("normal hold should not attempt a reserve")
	}
	if admitted := seatWireGuardCandidate(peer, true, true, func(sessioncount.Peer) int { return 0 }); !admitted {
		t.Fatal("central grant did not admit retry")
	}
}

func TestWireGuardCapacityRecoveryRetriesTheSameHeldHandshakeAfterRaise(t *testing.T) {
	now := time.Unix(1000, 0)
	stamp := now.Unix() - 1
	peer := sessioncount.Peer{Key: "waiting", User: "first", Cap: 2, Handshake: stamp, Endpoint: true, HaveRX: true}
	samples := map[string]sessioncount.Sample{peer.Key: {Handshake: stamp, Endpoint: true}}
	others := map[string]int{peer.User: 2}
	tracker := sessioncount.NewTracker()
	state := wireCapacityState{}
	rows := tracker.Seat([]sessioncount.Peer{peer}, now)
	_, stopped, slots := sessioncount.Assign(rows, others, now.Unix())
	if len(stopped) != 1 || len(slots) != 0 {
		t.Fatal("baseline did not gate the waiting handshake")
	}
	state.recover(rows, slots, samples, others, nil, now.Unix())
	state.remember(rows, nil, samples, nil, map[string]bool{peer.Key: true}, now.Unix())

	next := now.Add(time.Minute)
	peer.Cap = 3
	rows = tracker.Seat([]sessioncount.Peer{peer}, next)
	_, _, slots = sessioncount.Assign(rows, others, next.Unix())
	held := wireGuardStillHeld(now.Unix(), stamp, true, next.Unix(), int64(sessioncount.ReleaseAfter/time.Second))
	if !held || len(slots) != 0 {
		t.Fatal("baseline no longer reproduces stale hold and lost candidate")
	}

	slots, retry := state.recover(rows, slots, samples, others, nil, next.Unix())
	if len(slots) != 1 || slots[0].Handshake != stamp || !retry[peer.Key] {
		t.Fatal("the room change did not nominate the exact existing handshake")
	}
	accept := func(p sessioncount.Peer) int {
		if p.Key != peer.Key || p.User != peer.User {
			t.Fatal("attempted to reserve a different seat")
		}
		return 0
	}
	if seatWireGuardCandidate(peer, held, false, accept) || !seatWireGuardCandidate(peer, held, retry[peer.Key], accept) {
		t.Fatal("ordinary hold was bypassed, or event could not retry with a central grant")
	}
}

func TestWireGuardCapacityRecoveryDoesNotTreatAnObservedHandshakeAsDenied(t *testing.T) {
	const now = 1000
	state := wireCapacityState{}
	peer := sessioncount.Peer{Key: "quiet", User: "first", Cap: 2}
	raw := map[string]sessioncount.Sample{peer.Key: {Handshake: now - 60, Endpoint: true}}
	others := map[string]int{peer.User: 2}
	state.recover([]sessioncount.Peer{peer}, nil, raw, others, nil, now)
	state.remember([]sessioncount.Peer{peer}, nil, raw, nil, nil, now)
	peer.Cap = 3
	if _, next := state.recover([]sessioncount.Peer{peer}, nil, raw, others, nil, now+1); len(next) != 0 {
		t.Fatal("unobserved capacity denial created a seat from a raw handshake")
	}
}
