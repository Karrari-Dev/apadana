//go:build linux

package install

import (
	"bytes"
	"testing"
)

func TestInstallNATReadbackRejectsForeignOrBroadenedGraph(t *testing.T) {
	base := []byte(`{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"ip","name":"apdn_0011223344556677","handle":10,"comment":"owner:0011223344556677"}},{"chain":{"family":"ip","table":"apdn_0011223344556677","name":"postrouting","handle":11,"type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},{"rule":{"family":"ip","table":"apdn_0011223344556677","chain":"postrouting","handle":12,"comment":"owner:0011223344556677","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"apdwg0"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"ens3"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.52.0.0","len":24}}}},{"masquerade":null}]}}]}`)
	for _, c := range []struct {
		name  string
		raw   []byte
		valid bool
	}{{"exact", base, true}, {"foreign-owner", bytes.ReplaceAll(base, []byte("owner:0011223344556677"), []byte("foreign")), false}, {"broadened-pool", bytes.ReplaceAll(base, []byte(`"len":24`), []byte(`"len":16`)), false}, {"foreign-egress", bytes.ReplaceAll(base, []byte(`"ens3"`), []byte(`"ens4"`)), false}, {"wrong-hook", bytes.ReplaceAll(base, []byte(`"hook":"postrouting"`), []byte(`"hook":"prerouting"`)), false}, {"dormant-table", bytes.Replace(base, []byte(`"handle":10`), []byte(`"handle":10,"flags":["dormant"]`), 1), false}, {"extra-rule", bytes.Replace(base, []byte(`"nftables":[`), []byte(`"nftables":[{"set":{}},`), 1), false}} {
		t.Run(c.name, func(t *testing.T) {
			e := verifyNAT(c.raw, syntheticRequest().WireGuard, "apdn_0011223344556677", "owner:0011223344556677")
			if (e == nil) != c.valid {
				t.Fatal("NAT ownership validation mismatch")
			}
		})
	}
}
