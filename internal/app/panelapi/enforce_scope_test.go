package panelapi

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
)

func scopeUsers(n int, now int64) []wgipc.OpenVPNLimit {
	out := make([]wgipc.OpenVPNLimit, n)
	for i := range out {
		out[i] = wgipc.OpenVPNLimit{Name: fmt.Sprintf("%08d-1111-4111-8111-111111111111", i), Now: now}
	}
	return out
}

func sentNames(limits []wgipc.OpenVPNLimit, p enforcePlan) []string {
	var out []string
	for _, limit := range pick(limits, p.keep) {
		out = append(out, limit.Name)
	}
	return out
}

func TestPerSecondEnforceCoversOnlineAndChangedUsersWithAFullSweep(t *testing.T) {
	scope := newEnforceScope()
	start := time.Unix(1_800_000_000, 0)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	users := scopeUsers(400, at(0).Unix())
	online := users[7].Name
	pass := func(s int, live []string, mutate func([]wgipc.OpenVPNLimit), commit bool) (enforcePlan, []string) {
		limits := scopeUsers(400, at(s).Unix())
		if mutate != nil {
			mutate(limits)
		}
		scope.observe(live, at(s))
		p := scope.plan("openvpn", openVPNKeys(limits), openVPNDigests(limits), at(s))
		if commit {
			scope.commit(p)
		}
		return p, sentNames(limits, p)
	}
	p, sent := pass(0, []string{online}, nil, true)
	if !p.full || len(sent) != len(users) {
		t.Fatalf("first pass must be the full set: full=%v sent=%d", p.full, len(sent))
	}
	for s := 1; s <= 10; s++ {
		p, sent = pass(s, []string{online}, nil, true)
		if p.full || !slices.Equal(sent, []string{online}) {
			t.Fatalf("second %d: full=%v sent %d users, want only the online one", s, p.full, len(sent))
		}
	}
	newcomer := users[42].Name
	p, sent = pass(11, []string{online, newcomer}, nil, true)
	if p.full || !slices.Contains(sent, newcomer) || !slices.Contains(sent, online) || len(sent) != 2 {
		t.Fatalf("a user who came online between passes was not enforced on the next pass: %v", sent)
	}
	edited := users[99].Name
	cut := int64(5)
	p, sent = pass(12, []string{online}, func(limits []wgipc.OpenVPNLimit) { limits[99].Volume = &cut }, true)
	if !slices.Contains(sent, edited) || len(sent) != 3 {
		t.Fatalf("an offline user's edit was not sent on the next pass: %v", sent)
	}
	p, sent = pass(13, []string{online}, func(limits []wgipc.OpenVPNLimit) { limits[99].Volume = &cut }, true)
	if slices.Contains(sent, edited) {
		t.Fatalf("an unchanged offline user was sent again: %v", sent)
	}
	if !slices.Contains(sent, newcomer) {
		t.Fatalf("a user seen 2 s ago fell out of the per-second pass: %v", sent)
	}
	p, _ = pass(25, []string{online}, nil, false)
	if !p.full {
		t.Fatal("the full sweep did not run after 25 s")
	}
	p, _ = pass(26, []string{online}, nil, true)
	if !p.full {
		t.Fatal("a full sweep that was not delivered was not retried")
	}
	p, sent = pass(27, []string{online}, nil, true)
	if p.full {
		t.Fatal("a full sweep ran again one second after the last one")
	}
	p, sent = pass(42, []string{online}, nil, true)
	if slices.Contains(sent, newcomer) {
		t.Fatalf("a user gone for 31 s is still in the per-second pass: %v", sent)
	}
	p, sent = pass(51, nil, nil, true)
	if !p.full || len(sent) != len(users) {
		t.Fatalf("second full sweep: full=%v sent=%d", p.full, len(sent))
	}
}

func TestOnlineUserGetsAFreshDecisionEverySecond(t *testing.T) {
	scope := newEnforceScope()
	start := time.Unix(1_800_000_000, 0)
	name := scopeUsers(1, 0)[0].Name
	for s := 0; s < 60; s++ {
		now := start.Add(time.Duration(s) * time.Second)
		limits := scopeUsers(50, now.Unix())
		deadline := start.Unix() + 30
		limits[0].Deadline = deadline
		scope.observe([]string{name}, now)
		p := scope.plan("openvpn", openVPNKeys(limits), openVPNDigests(limits), now)
		sent := pick(limits, p.keep)
		if len(sent) == 0 || sent[0].Name != name || sent[0].Now != now.Unix() {
			t.Fatalf("second %d: the online user's decision with the current time was not sent", s)
		}
		scope.commit(p)
	}
}
