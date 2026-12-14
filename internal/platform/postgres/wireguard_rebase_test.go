package postgres

import (
	"math"
	"testing"
)

func TestRebaseTargetJumpsAboveNodeHighwater(t *testing.T) {
	cases := []struct {
		name                   string
		pg, pr, pp, ng, nr, np int64
		same                   bool
		wantBase, wantPolicy   int64
		wantOK                 bool
	}{
		{"restored panel behind node", 2, 2, 2, 2, 3, 3, false, 3, 4, true},
		{"conflict at the same revision", 2, 5, 4, 2, 5, 4, false, 5, 5, true},
		{"node policy ahead of panel policy", 1, 3, 2, 1, 7, 6, false, 7, 7, true},
		{"in sync", 2, 4, 3, 2, 4, 3, true, 0, 0, false},
		{"panel ahead of node", 2, 6, 5, 2, 4, 3, false, 0, 0, false},
		{"generation moved on node", 2, 2, 2, 3, 1, 3, false, 0, 0, false},
		{"panel without policy", 1, 1, 0, 1, 2, 1, false, 0, 0, false},
		{"revision overflow", 1, 1, 1, 1, math.MaxInt64 - 1, 1, false, 0, 0, false},
	}
	for _, c := range cases {
		base, policy, ok := RebaseTarget(c.pg, c.pr, c.pp, c.ng, c.nr, c.np, c.same)
		if ok != c.wantOK || base != c.wantBase || policy != c.wantPolicy {
			t.Fatalf("%s: got %d %d %v", c.name, base, policy, ok)
		}
		if ok && (base+1 <= c.nr || policy <= c.np || policy <= c.pp) {
			t.Fatalf("%s: next command is not above the node", c.name)
		}
	}
}
