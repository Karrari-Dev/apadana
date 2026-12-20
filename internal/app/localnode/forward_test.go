package localnode

import (
	"fmt"
	"strings"
	"testing"
)

func TestTransitProgramCoversPoolsAndMSSClamping(t *testing.T) {
	program, ok := transitProgram("ens3")
	if !ok || !transitReady(program, "ens3") {
		t.Fatal("the transit program does not cover the pools and mss clamping")
	}
	if !strings.Contains(program, "add chain ip apadana_transit forward { type filter hook forward priority mangle ; policy accept ; }") || !strings.Contains(program, "add rule ip apadana_transit forward tcp flags syn / syn,rst tcp option maxseg size set rt mtu") {
		t.Fatal("the transit program is missing the forward mss clamping rule")
	}
	var legacy strings.Builder
	legacy.WriteString("table ip apadana_transit {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	for _, pool := range transitPools {
		fmt.Fprintf(&legacy, "\t\toifname \"ens3\" ip saddr %s masquerade\n", pool)
	}
	legacy.WriteString("\t}\n}\n")
	if transitReady(legacy.String(), "ens3") {
		t.Fatal("legacy table without mss clamping was accepted")
	}
	listed := strings.TrimSuffix(legacy.String(), "}\n") + "\tchain forward {\n\t\ttype filter hook forward priority mangle; policy accept;\n\t\ttcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n\t}\n}\n"
	if !transitReady(listed, "ens3") {
		t.Fatal("nft listed table with mss clamping was rejected")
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
