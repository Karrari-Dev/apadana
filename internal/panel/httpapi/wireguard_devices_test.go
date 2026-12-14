package httpapi

import (
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
)

func TestWGUserBodiesHaveNoSeparateDeviceCount(t *testing.T) {
	for _, body := range []string{`{"wireguard_devices":2}`, `{"max_connections":2,"wireguard_devices":3}`} {
		if _, err := wgHTTPParsePatch(t, body); err == nil {
			t.Fatalf("%s accepted a separate device count", body)
		}
	}
	p, err := wgHTTPParsePatch(t, `{"max_connections":2}`)
	if err != nil || !p.Policy.MaxConnections.Present || p.Policy.MaxConnections.Value == nil || *p.Policy.MaxConnections.Value != 2 {
		t.Fatal("control: a max_connections change was not parsed", err)
	}
	two := int64(2)
	in, err := wgCreateInput(wgservice.ChangeInput{Username: users.Field[string]{Present: true, Value: "dev"}, NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{1}}, Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &two}, ConnectionMode: users.Field[string]{Present: true, Value: "strict"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := users.WireGuardDeviceCount(in.Policy); in.Policy.MaxConnections == nil || got != 2 {
		t.Fatalf("create with max_connections 2 derives %d devices, want 2", got)
	}
}
