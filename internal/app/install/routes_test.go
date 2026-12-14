package install

import (
	"bytes"
	"testing"
)

func TestInstallRoutesPreserveUnknownAndRequireOwnedConnectedRoute(t *testing.T) {
	base := []byte(`[{"dst":"10.52.0.0/24","dev":"apdwg0","protocol":"kernel","scope":"link","prefsrc":"10.52.0.1"},{"dst":"default","dev":"ens3","gateway":"192.0.2.1"}]`)
	for _, c := range []struct {
		name                  string
		raw                   []byte
		owned, require, valid bool
	}{{"owned", base, true, true, true}, {"fresh-conflict", base, false, false, false}, {"foreign-device", bytes.ReplaceAll(base, []byte("apdwg0"), []byte("ens3")), true, true, false}, {"foreign-protocol", bytes.ReplaceAll(base, []byte("kernel"), []byte("static")), true, true, false}, {"foreign-host", bytes.ReplaceAll(base, []byte("10.52.0.0/24"), []byte("10.52.0.8/32")), true, true, false}, {"missing-required", []byte(`[]`), true, true, false}, {"fresh-empty", []byte(`[]`), false, false, true}} {
		t.Run(c.name, func(t *testing.T) {
			e := validateRoutes(c.raw, syntheticRequest().WireGuard, c.owned, c.require)
			if (e == nil) != c.valid {
				t.Fatal("route ownership validation mismatch")
			}
		})
	}
}
