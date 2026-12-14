package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
)

func TestProtocolUsageSplitsOpenVPNAndAnyConnect(t *testing.T) {
	s := &Service{}
	s.resetMarksLoaded = true
	a := "11111111-1111-4111-8111-111111111111"
	b := "22222222-2222-4222-8222-222222222222"
	s.SetOpenVPNLive(map[string]accounting.Credit{a: {UploadBytes: 10, DownloadBytes: 20}, b: {}})
	s.usageMu.Lock()
	s.ocservLive = map[string]accounting.Credit{a: {UploadBytes: 3, DownloadBytes: 4}, b: {UploadBytes: 5, DownloadBytes: 6}}
	s.usageMu.Unlock()
	got := s.ProtocolUsage()
	if got[a]["openvpn"] != [2]int64{10, 20} || got[a]["ocserv"] != [2]int64{3, 4} || got[b]["ocserv"] != [2]int64{5, 6} {
		t.Fatalf("%v", got)
	}
	if _, ok := got[b]["openvpn"]; ok {
		t.Fatalf("zero openvpn row kept: %v", got)
	}
	if len((*Service)(nil).ProtocolUsage()) != 0 {
		t.Fatal("nil service")
	}
}
