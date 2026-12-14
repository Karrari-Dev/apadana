package nodesvc

import "testing"

func TestDecommissionDetachesTheJobFirst(t *testing.T) {
	order := decommissionOrder()
	if len(order) != 2 || order[0] != "detach" || order[1] != "delete" {
		t.Fatal(order)
	}
}
