package wgservice

import (
	"math"
	"testing"
)

func TestDesiredRebaseAfterRestore(t *testing.T) {
	cases := []struct {
		applied, desired, want int64
		rebase                 bool
	}{
		{0, 1, 1, false},
		{5, 5, 5, false},
		{4, 9, 9, false},
		{12, 7, 13, true},
		{8, 1, 9, true},
		{math.MaxInt64, 3, 3, false},
	}
	for _, c := range cases {
		got, ok := desiredRebase(c.applied, c.desired)
		if got != c.want || ok != c.rebase {
			t.Fatalf("applied %d desired %d: got %d %v, want %d %v", c.applied, c.desired, got, ok, c.want, c.rebase)
		}
	}
}
