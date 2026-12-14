package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/users"
)

func TestResellerUseCarriesOnlyWhatTheEditTouches(t *testing.T) {
	volume := int64(500)
	current := users.Account{OwnerID: 7, NodeIDs: []string{"n1"}, Policy: users.Policy{VolumeBytes: &volume, OpenVPNEnabled: true}}
	rename := mutationRequest{control: actionControl{Kind: "change"}, change: users.Change{Username: users.Field[string]{Present: true, Value: "next"}}}
	use := resellerUseFrom(current, rename, true)
	if use.Activating || use.VolumeSet || use.SpeedSet || use.OpenVPN || len(use.Nodes) != 0 || !use.Reseller {
		t.Fatalf("a rename carried gate inputs: %+v", use)
	}
	enable := mutationRequest{control: actionControl{Kind: "change"}, change: users.Change{
		Active:  users.Field[bool]{Present: true, Value: true},
		NodeIDs: users.Field[[]string]{Present: true, Value: []string{"n2"}},
		Policy:  users.PolicyChange{WireGuardEnabled: users.Field[bool]{Present: true, Value: true}},
	}}
	use = resellerUseFrom(current, enable, false)
	if !use.Activating || use.Reseller || use.OpenVPN || !use.WireGuard || len(use.Nodes) != 1 || use.Nodes[0] != "n2" {
		t.Fatalf("enable became %+v", use)
	}
	off := mutationRequest{control: actionControl{Kind: "change"}, change: users.Change{Active: users.Field[bool]{Present: true, Value: false}}}
	if use = resellerUseFrom(current, off, true); use.Activating {
		t.Fatal("a disable counted as a re-enable")
	}
}
