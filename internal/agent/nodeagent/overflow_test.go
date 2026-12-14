package nodeagent

import "testing"

func TestOverflowKeepsTheOlderSession(t *testing.T) {
	cisco := seat{Protocol: "anyconnect", ID: "4", Connected: 100}
	openvpn := seat{Protocol: "openvpn", ID: "9", Connected: 200}
	extra := overflowSeats("strict", 1, []seat{openvpn, cisco})
	if len(extra) != 1 || extra[0] != openvpn {
		t.Fatalf("newer session stayed %#v", extra)
	}
	if overflowSeats("strict", 1, []seat{cisco}) != nil {
		t.Fatal("the only live session was released")
	}
	if overflowSeats("strict", 1, nil) != nil {
		t.Fatal("an empty seat list released a session")
	}
	soft := overflowSeats("soft", 0, []seat{{Protocol: "l2tp", ID: "8", Connected: 100}, openvpn})
	if len(soft) != 1 || soft[0] != openvpn {
		t.Fatalf("soft mode released l2tp %#v", soft)
	}
	unknown := overflowSeats("strict", 1, []seat{{Protocol: "anyconnect", ID: "1", Connected: 0}, cisco})
	if len(unknown) != 1 || unknown[0].Connected != 0 {
		t.Fatalf("a timed session was released before an unknown one %#v", unknown)
	}
}
