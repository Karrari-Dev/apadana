//go:build linux

package nodeagent

import "testing"

func TestL2TPUpRecordsTheInterface(t *testing.T) {
	if !contains(nodeL2TPUp, "${IFNAME:-}") {
		t.Fatal("the tunnel name was not recorded")
	}
}

func contains(body, part string) bool {
	return len(part) > 0 && len(body) >= len(part) && (body == part || indexOf(body, part) >= 0)
}

func indexOf(body, part string) int {
	for i := 0; i+len(part) <= len(body); i++ {
		if body[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}
