package nodeagent

import (
	"bytes"
	"testing"
)

func TestRateBatchKeepsEachUsersOwnRate(t *testing.T) {
	q := ifbName("apnode0")
	if len(q) > 15 || q == ifbName("apnodeov0") {
		t.Fatalf("ifb name %q", q)
	}
	var w bytes.Buffer
	rateAddLines(&w, rateBinding{Dev: "apnode0", IP: "10.80.0.2", Kbps: 2000, Class: "a", Handle: "10", Burst: "25000"})
	rateAddLines(&w, rateBinding{Dev: "apnode0", IP: "10.80.0.3", Kbps: 10000, Class: "b", Handle: "11", Burst: "125000", Quantum: "1514"})
	want := "class replace dev apnode0 parent 1:1 classid 1:a htb rate 2000kbit ceil 2000kbit burst 25000\n" +
		"filter add dev apnode0 parent 1: protocol ip prio 10 u32 match ip dst 10.80.0.2/32 flowid 1:a\n" +
		"class replace dev " + q + " parent 1:1 classid 1:a htb rate 2000kbit ceil 2000kbit burst 25000\n" +
		"filter add dev " + q + " parent 1: protocol ip prio 10 u32 match ip src 10.80.0.2/32 flowid 1:a\n" +
		"class replace dev apnode0 parent 1:1 classid 1:b htb rate 10000kbit ceil 10000kbit burst 125000 quantum 1514\n" +
		"filter add dev apnode0 parent 1: protocol ip prio 11 u32 match ip dst 10.80.0.3/32 flowid 1:b\n" +
		"class replace dev " + q + " parent 1:1 classid 1:b htb rate 10000kbit ceil 10000kbit burst 125000 quantum 1514\n" +
		"filter add dev " + q + " parent 1: protocol ip prio 11 u32 match ip src 10.80.0.3/32 flowid 1:b\n"
	if w.String() != want {
		t.Fatalf("rate batch\n%s", w.String())
	}
	var d bytes.Buffer
	rateDeleteLines(&d, rateBinding{Dev: "apnode0", Class: "a", Handle: "10"}, true)
	if d.String() != "filter del dev apnode0 parent 1: protocol ip prio 10\nfilter del dev "+q+" parent 1: protocol ip prio 10\nclass del dev apnode0 classid 1:a\nclass del dev "+q+" classid 1:a\n" {
		t.Fatalf("rate delete\n%s", d.String())
	}
}
