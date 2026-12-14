package sessioncount

import (
	"reflect"
	"testing"
)

func TestGateArgsClearAllowedIPsAndKeepThePeer(t *testing.T) {
	want := []string{"set", "wg0", "peer", "K", "allowed-ips", ""}
	for _, tc := range []struct {
		present bool
		have    string
	}{{false, ""}, {true, "10.0.0.2/32"}} {
		args, ok := GateArgs("wg0", "K", tc.present, tc.have)
		if !ok || !reflect.DeepEqual(args, want) {
			t.Fatalf("present=%t have=%q: got %q %t", tc.present, tc.have, args, ok)
		}
	}
	for _, have := range []string{"(none)", ""} {
		if _, ok := GateArgs("wg0", "K", true, have); ok {
			t.Fatalf("an already gated peer (%q) was set again", have)
		}
	}
	if _, ok := GateArgs("", "K", false, ""); ok {
		t.Fatal("a gate with no interface was accepted")
	}
}
