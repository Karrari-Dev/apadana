package wireguardexec

import (
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
)

func TestStrictWireGuardTrafficRequiresAnApprovedSeat(t *testing.T) {
	limit := int64(1)
	peer := [32]byte{1}
	other := [32]byte{2}
	approve := func(key [32]byte) bool { return key == peer }
	cases := []struct {
		name    string
		policy  wgpolicy.Spec
		key     [32]byte
		approve func([32]byte) bool
		want    bool
	}{
		{"unknown", wgpolicy.Spec{ConnectionMode: "strict", MaxConnections: &limit}, peer, nil, false},
		{"different peer", wgpolicy.Spec{ConnectionMode: "strict", MaxConnections: &limit}, other, approve, false},
		{"approved", wgpolicy.Spec{ConnectionMode: "strict", MaxConnections: &limit}, peer, approve, true},
		{"soft", wgpolicy.Spec{ConnectionMode: "soft", MaxConnections: &limit}, peer, nil, true},
		{"unlimited", wgpolicy.Spec{ConnectionMode: "unlimited"}, peer, nil, true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			p := &policyRuntime{connectionSeat: tt.approve}
			if got := p.connectionSeatAllows(tt.policy, tt.key); got != tt.want {
				t.Fatalf("seat decision = %v, want %v", got, tt.want)
			}
		})
	}
}
