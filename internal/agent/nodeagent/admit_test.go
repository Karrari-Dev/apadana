package nodeagent

import "testing"

func TestAdmitKeepsOneAccountTotal(t *testing.T) {
	if !admit(2, 2, 5) || admit(3, 2, 5) || admit(0, 5, 5) {
		t.Fatal("connection total was not one ceiling")
	}
	if !admit(8, 8, 0) {
		t.Fatal("empty ceiling refused a session")
	}
}

func TestDoorCapLeavesSoftAndUnlimitedOpen(t *testing.T) {
	if doorCap("strict", 9) != 9 || doorCap("strict", 1) != 1 {
		t.Fatal("a strict cap was not kept")
	}
	if doorCap("soft", 4) != 0 || doorCap("unlimited", 4) != 0 || doorCap("strict", 0) != 0 {
		t.Fatal("soft, unlimited, or zero became a login door")
	}
	if chapLine("ada", "secret", false) != `ada * "secret" *` || chapLine("ada", "secret", true) != `#GATE ada * "secret" *` {
		t.Fatal("the chap line did not gate before login")
	}
}
