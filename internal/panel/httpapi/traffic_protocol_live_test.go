package httpapi

import "testing"

type fixedProtocolUsage map[string]map[string][2]int64

func (f fixedProtocolUsage) ProtocolUsage() map[string]map[string][2]int64 { return f }

func TestUserProtocolUsageAddsOpenVPNAndAnyConnect(t *testing.T) {
	h := &trafficHandler{usage: fixedProtocolUsage{"r1": {"openvpn": {10, 90}, "ocserv": {4, 16}}, "r2": {"openvpn": {1, 1}}}}
	raw := map[string]trafficPair{"wireguard": {rx: 300, tx: 100}, "l2tp": {rx: 50, tx: 5}}
	if err := h.userProtocolUsage("r1", raw); err != nil {
		t.Fatal(err)
	}
	out, err := userTrafficReport(1, "u1", raw)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]trafficProtocol{}
	for _, p := range out.ByProtocol {
		got[p.Protocol] = p
	}
	if len(out.ByProtocol) != 4 || got["openvpn"].RX != 90 || got["openvpn"].TX != 10 || got["anyconnect"].RX != 16 || got["anyconnect"].TX != 4 || got["wireguard"].Total != 400 || got["l2tp_ipsec"].Total != 55 {
		t.Fatalf("by protocol %+v", got)
	}
	if out.Total != 400+55+100+20 {
		t.Fatalf("total %d", out.Total)
	}
}

func TestProtocolUsageWithoutSourceKeepsStoredRows(t *testing.T) {
	h := &trafficHandler{}
	raw := map[string]trafficPair{"wireguard": {rx: 3, tx: 1}}
	if err := h.userProtocolUsage("r1", raw); err != nil || len(raw) != 1 || raw["wireguard"].rx != 3 {
		t.Fatalf("%v %+v", err, raw)
	}
}

func TestProtocolUsageRejectsNegative(t *testing.T) {
	if err := addProtocolUsage(map[string]trafficPair{}, map[string][2]int64{"openvpn": {-1, 0}}); err == nil {
		t.Fatal("negative accepted")
	}
}
