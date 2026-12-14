package localnode

import "testing"

func TestTransitProgramCoversTheThreePools(t *testing.T) {
	program, ok := transitProgram("ens3")
	if !ok || !transitReady(program, "ens3") {
		t.Fatal("the transit program does not cover the three pools")
	}
	for _, name := range []string{"", "lo", "apovpn0", "apocs0", "apdwg0", "Eth0", "ens3;drop"} {
		if _, ok = transitProgram(name); ok {
			t.Fatal("an unsafe egress was accepted")
		}
	}
	name, ok := egressName("default via 192.0.2.1 dev ens3 proto dhcp\n")
	if !ok || name != "ens3" {
		t.Fatal("the default interface was not read")
	}
	if _, ok = egressName("default via 192.0.2.1 dev lo\n"); ok {
		t.Fatal("loopback was accepted as egress")
	}
}
