package wgservice

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestWGProductCatalogPGRealAssignmentsAndCapabilities(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	before := managedFullSnapshot(t, f)
	for _, id := range []int64{0, a.ID} {
		c, e := f.service.Catalog(f.ctx, f.token, id)
		if e != nil || c.Version != "1.0.1" || !c.ManagedPolicies || len(c.Nodes) != 1 || c.Nodes[0].ID != 1 || c.Nodes[0].Name != "Main" || !c.Nodes[0].Main || len(c.Protocols) != 1 || c.Protocols[0] != "wireguard" || c.DeviceConnectionLimit || c.Sessions || c.Subscription || !c.Bulk {
			t.Fatal("catalog fabricated capabilities or lost registered main")
		}
		raw, e := json.Marshal(c)
		if e != nil {
			t.Fatal("catalog encoding failed")
		}
		for _, private := range []string{wgServicePGNodeOne, wgServicePGInterfaceOne, "vpn.example.test", "public_key", "private_key", "is_online", "heartbeat"} {
			if strings.Contains(string(raw), private) {
				t.Fatal("catalog leaked private metadata or fabricated health")
			}
		}
	}
	mutationUnchanged(t, f, before)
	if _, e := f.service.Catalog(f.ctx, f.token, a.ID+999); !errors.Is(e, ErrNotFound) {
		t.Fatal("unknown account catalog accepted")
	}
	if _, e := f.service.Catalog(f.ctx, [32]byte{22}, 0); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown session authorized")
	}

}

func TestWGProductCatalogPGMissingTrustedInterfaceFailsClosed(t *testing.T) {
	f := managedPG(t)
	delete(f.service.interfaces, wgServicePGNodeOne)
	if _, e := f.service.Catalog(f.ctx, f.token, 0); !errors.Is(e, ErrNotReady) {
		t.Fatal("unconfigured main reported ready")
	}
}
