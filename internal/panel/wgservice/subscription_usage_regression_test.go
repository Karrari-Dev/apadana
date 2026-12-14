package wgservice

import (
	"apadana.local/apadana/internal/domain/accounting"
	"testing"
)

func TestSubscriptionPeriodVolumeReplacesStoredOpenVPN(t *testing.T) {
	const resource = "a39c580e-95a8-4595-9897-97a3fe0d0ad6"
	s := &Service{}
	s.SetOpenVPNLive(map[string]accounting.Credit{resource: {UploadBytes: 90, DownloadBytes: 120}})
	cutUp, cutDown, lateUp, lateDown := int64(30), int64(40), int64(5), int64(6)
	up, down, ok := s.periodVolume(resource, 100, 150, 60, 90, &cutUp, &cutDown, &lateUp, &lateDown)
	if !ok || up != 95 || down != 134 {
		t.Fatalf("got up=%d down=%d ok=%v", up, down, ok)
	}
	if _, _, ok := s.periodVolume(resource, 100, 150, 60, 90, &cutUp, nil, &lateUp, &lateDown); ok {
		t.Fatal("partial period accepted")
	}
}
