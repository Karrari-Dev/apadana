package httpapi

import "testing"

func TestTrafficUserPath(t *testing.T) {
	for path, want := range map[string]int64{"/api/v1/traffic/users/7": 7, "/api/v1/traffic/users/520": 520} {
		if got, ok := trafficUserPath(path); !ok || got != want {
			t.Fatalf("%s: %d %v", path, got, ok)
		}
	}
	for _, path := range []string{"/api/v1/traffic/users/", "/api/v1/traffic/users/0", "/api/v1/traffic/users/-1", "/api/v1/traffic/users/7/reset", "/api/v1/traffic/users/a", "/api/v1/traffic/users/1234567890123456789"} {
		if _, ok := trafficUserPath(path); ok {
			t.Fatalf("%s accepted", path)
		}
	}
}

func TestUserTrafficReportListsEveryProtocol(t *testing.T) {
	out, err := userTrafficReport(9, "u9", map[string]trafficPair{"wireguard": {rx: 300, tx: 100}, "l2tp": {rx: 50, tx: 5}, "openvpn": {rx: 7, tx: 3}})
	if err != nil {
		t.Fatal(err)
	}
	if out.RX != 357 || out.TX != 108 || out.Total != 465 || out.UserID != 9 || out.Username != "u9" {
		t.Fatalf("totals %+v", out)
	}
	if len(out.ByProtocol) != 4 {
		t.Fatalf("protocols %+v", out.ByProtocol)
	}
	got := map[string]int64{}
	for _, p := range out.ByProtocol {
		got[p.Protocol] = p.Total
	}
	if got["wireguard"] != 400 || got["openvpn"] != 10 || got["anyconnect"] != 0 || got["l2tp_ipsec"] != 55 {
		t.Fatalf("by protocol %+v", got)
	}
	if out.Daily == nil || out.Weekly == nil || out.Monthly == nil {
		t.Fatal("nil series")
	}
}
