//go:build linux

package openvpn

import "testing"

func TestShapeInPlaceReadsTheKernelRates(t *testing.T) {
	classes := htbClassRates("class htb 1:1 root rate 10Gbit ceil 10Gbit burst 1600b cburst 1600b\nclass htb 1:2c02 parent 1: prio 0 rate 2Mbit ceil 2Mbit burst 2500b cburst 1600b\nclass htb 1:2c03 parent 1: prio 0 rate 10Mbit ceil 10Mbit burst 12500b cburst 1600b\n")
	if classes["2c02"] != 2000000 || classes["2c03"] != 10000000 {
		t.Fatal("class rates were not read in bits")
	}
	filters := filterClasses("filter parent 1: protocol ip pref 11266 flower chain 0 handle 0x2c02 classid 1:2c02\n  eth_type ipv4\n  dst_ip 10.71.44.2\n  skip_hw\n")
	if !filters["2c02"] || filters["2c03"] {
		t.Fatal("filter classes were not read")
	}
	installed := map[string]int64{"2c02": 2000000}
	present := map[string]bool{"2c02": true, "2c03": true}
	if !shapeInPlace("10.71.44.2", 2000, installed, present) {
		t.Fatal("an installed rate was not recognised")
	}
	if shapeInPlace("10.71.44.2", 10000, installed, present) {
		t.Fatal("a changed rate was treated as installed")
	}
	if shapeInPlace("10.71.44.3", 0, installed, present) {
		t.Fatal("a leftover class was treated as cleared")
	}
	if !shapeInPlace("10.71.44.4", 0, installed, present) {
		t.Fatal("an absent class was not treated as cleared")
	}
}
