package nodesvc

import "testing"

func TestFailingUnitsMatchTheAgentReport(t *testing.T) {
	units := failingUnits([]UnitStatus{{ID: "wireguard", Unit: "apadana-node-wg", Status: "active"}, {ID: "l2tp", Unit: "apadana-node-l2tp", Status: "failed"}, {ID: "openvpn", Status: ""}})
	if len(units) != 2 || units[0] != "apadana-node-l2tp (failed)" || units[1] != "openvpn (unknown)" {
		t.Fatal(units)
	}
}
