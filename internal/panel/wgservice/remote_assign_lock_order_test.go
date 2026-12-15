package wgservice

import (
	"slices"
	"testing"
)

func TestAssignmentNodeLockOrderMatchesUsageReset(t *testing.T) {
	nodes := map[int64]struct{}{20: {}, 3: {}, 101: {}, 2: {}}
	if got := orderedAssignmentNodeIDs(nodes); !slices.Equal(got, []int64{2, 3, 20, 101}) {
		t.Fatalf("node lock order = %v", got)
	}
	if got := orderedAssignmentNodeIDs(nil); len(got) != 0 {
		t.Fatalf("empty node set acquired %v", got)
	}
}
