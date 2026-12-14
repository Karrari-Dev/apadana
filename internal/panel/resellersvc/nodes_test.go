package resellersvc

import "testing"

func TestLocationAllowedMatchesTheShopList(t *testing.T) {
	if !locationAllowed(nil, 1) || !locationAllowed([]int64{}, 2) {
		t.Fatal("empty allow list rejected a node")
	}
	if locationAllowed([]int64{2}, 1) {
		t.Fatal("main node was allowed without being listed")
	}
	if !locationAllowed([]int64{1, 2}, 1) || !locationAllowed([]int64{1, 2}, 2) {
		t.Fatal("listed node was rejected")
	}
}

func TestMovedPanelHostStillAdmitsTheAdmin(t *testing.T) {
	s := &Store{originHost: "203.0.113.10:8443", hostname: "203.0.113.10", originPort: 8443, hosts: map[string]int64{}, paths: map[string]string{}, ports: map[int]bool{}}
	SetCurrentAdminHost(func() string { return "203.0.113.10:2000" })
	t.Cleanup(func() { SetCurrentAdminHost(nil) })
	kind, _, ok := s.Match("203.0.113.10:2000")
	if !ok || kind != "admin" || !s.AdmitLogin("203.0.113.10:2000", "admin", 1) {
		t.Fatal("moved panel")
	}
	if s.AdmitLogin("203.0.113.10:2000", "reseller", 1) || s.ExtraHost("203.0.113.10:2000") {
		t.Fatal("reseller on the panel port")
	}
	if _, _, ok = s.Match("203.0.113.10:8444"); ok {
		t.Fatal("other port")
	}
	SetCurrentAdminHost(func() string { return "203.0.113.10:443" })
	kind, _, ok = s.Match("203.0.113.10:443")
	if !ok || kind != "admin" {
		t.Fatal("port 443")
	}
}
