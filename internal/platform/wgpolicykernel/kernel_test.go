package wgpolicykernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/wgnative"
)

func kernelTarget(t *testing.T) (Config, Target) {
	t.Helper()
	p, e := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", ResourceID: "33333333-3333-4333-8333-333333333333", Generation: 1, Revision: 1, Lifetime: "44444444-4444-4444-8444-444444444444", MeterEpoch: "55555555-5555-4555-8555-555555555555", ConnectionMode: "strict", ExpiryMode: "none", SpeedKbps: func() *int64 { v := int64(1000); return &v }()})
	if e != nil {
		t.Fatal(e)
	}
	return Config{NodeID: p.Spec().NodeID, NamespaceID: "66666666-6666-4666-8666-666666666666", InterfaceID: "77777777-7777-4777-8777-777777777777", Native: wgnative.Interface{Name: "apdt0", Index: 12, PublicKey: [32]byte{1}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1"), OwnershipDirectory: "/private"}, Target{Policy: p, AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}
}
func TestKernelTypedValidationAndStableMinor(t *testing.T) {
	cfg, target := kernelTarget(t)
	if validateConfig(cfg) != nil {
		t.Fatal("valid cfg")
	}
	d := &Driver{cfg: cfg}
	n, e := d.target(target)
	if e != nil || n != 2 {
		t.Fatal("unstable minor")
	}
	if derive(cfg) != derive(cfg) || len(derive(cfg).IFB) > 15 {
		t.Fatal("unstable names")
	}
	for _, addr := range []string{"10.41.0.0/32", "10.41.0.1/32", "10.41.0.255/32", "10.42.0.2/32", "10.41.0.2/24", "::1/128"} {
		t.Run(addr, func(t *testing.T) {
			bad := target
			bad.AddressIPv4 = netip.MustParsePrefix(addr)
			if _, e = d.target(bad); e == nil {
				t.Fatal("unsafe placement")
			}
		})
	}
	cfg.Pool = netip.MustParsePrefix("10.41.0.0/16")
	cfg.ServerAddress = netip.MustParseAddr("10.41.0.1")
	d.cfg = cfg
	target.AddressIPv4 = netip.MustParsePrefix("10.41.255.254/32")
	if n, e = d.target(target); e != nil || n != 65534 {
		t.Fatal("max minor unsupported")
	}
	target.AddressIPv4 = netip.MustParsePrefix("10.41.255.255/32")
	if _, e = d.target(target); e == nil {
		t.Fatal("reserved default minor adopted")
	}
}
func TestKernelClockBoundsNeverExtendSignedUntil(t *testing.T) {
	for _, v := range []struct {
		name                   string
		stamp                  ClockSample
		until, boot, cap, want int64
		bad                    bool
	}{{"capfive", ClockSample{100, 1}, 200, 1, 5000, 5000, false}, {"shortproof", ClockSample{100, 1}, 102, 1, 5000, 2000, false}, {"elapsedceil", ClockSample{100, 1}, 102, 1000002, 5000, 1998, false}, {"expired", ClockSample{100, 1}, 100, 1, 5000, 0, true}, {"backwardboot", ClockSample{100, 2}, 110, 1, 5000, 0, true}, {"stale", ClockSample{100, 1}, 110, int64(6 * time.Second), 5000, 0, true}} {
		t.Run(v.name, func(t *testing.T) {
			got, e := remaining(v.stamp, v.until, v.boot, v.cap)
			if v.bad {
				if e == nil {
					t.Fatal("unsafe stamp")
				}
			} else if e != nil || got != v.want {
				t.Fatal("deadline changed", got, e)
			}
		})
	}
}

func nftFixture(d *Driver, admitted []any, watch []any) []byte {
	objects := []any{map[string]any{"metainfo": map[string]any{"version": "1.0.9", "json_schema_version": 1}}, map[string]any{"table": map[string]any{"family": "inet", "name": d.names.Table, "handle": 1, "comment": "apadana:" + d.marker.Owner}}}
	for _, name := range []string{"from_wg", "to_wg", "input", "output", "forward"} {
		m := map[string]any{"family": "inet", "table": d.names.Table, "name": name, "handle": 1}
		if name == "input" || name == "output" || name == "forward" {
			m["type"] = "filter"
			m["hook"] = name
			m["prio"] = -150
			m["policy"] = "accept"
		}
		objects = append(objects, map[string]any{"chain": m})
	}
	for _, s := range []struct {
		name, kind string
		size       int
		elements   []any
	}{{"watchdog", "ifname", watchdogSize, watch}, {"admitted", "ipv4_addr", maxPeers, admitted}} {
		m := map[string]any{"family": "inet", "table": d.names.Table, "name": s.name, "type": s.kind, "size": s.size, "flags": []string{"timeout"}}
		if len(s.elements) > 0 {
			m["elem"] = s.elements
		}
		objects = append(objects, map[string]any{"set": m})
	}
	for n, r := range d.rules() {
		objects = append(objects, map[string]any{"rule": map[string]any{"family": "inet", "table": d.names.Table, "chain": r.chain, "comment": fmt.Sprintf("%s/r%d", d.marker.Owner, n), "expr": r.expr}})
	}
	raw, _ := json.Marshal(map[string]any{"nftables": objects})
	return raw
}
func TestKernelNFTExactIdentityAndVetoGraph(t *testing.T) {
	cfg, target := kernelTarget(t)
	d := &Driver{cfg: cfg, names: derive(cfg), marker: marker{Owner: "88888888-8888-4888-8888-888888888888"}, targets: map[uint16]persistedTarget{2: targetRecord(target)}}
	raw := nftFixture(d, []any{"10.41.0.2"}, nil)
	if s, e := d.parseNFT(raw); e != nil || len(s.admitted) != 1 {
		t.Fatal("valid profile rejected", e)
	}
	base := string(d.nftBase())
	if strings.Contains(base, "flush") || strings.Contains(base, "accept comment") || !strings.Contains(base, "ip daddr != @admitted drop") {
		t.Fatal("veto graph bypass")
	}
	for _, mode := range []string{"owner", "rule", "foreignobject", "duplicate", "watchdogindefinite"} {
		t.Run(mode, func(t *testing.T) {
			bad := string(raw)
			switch mode {
			case "owner":
				bad = strings.Replace(bad, "apadana:"+d.marker.Owner, "apadana:foreign", 1)
			case "rule":
				bad = strings.Replace(bad, `"op":"!="`, `"op":"=="`, 1)
			case "foreignobject":
				bad = strings.Replace(bad, `"name":"from_wg"`, `"name":"foreign"`, 1)
			case "duplicate":
				bad = strings.Replace(bad, `"name":"to_wg"`, `"name":"from_wg"`, 1)
			case "watchdogindefinite":
				bad = string(nftFixture(d, nil, []any{cfg.Native.Name}))
			}
			if _, e := d.parseNFT([]byte(bad)); e == nil {
				t.Fatal("unsafe owned profile accepted")
			}
		})
	}
}
func tcFixture(d *Driver, t Target, up bool) tcGraph {
	n, _ := d.target(t)
	root := map[string]any{"kind": "htb", "handle": "1:", "root": true, "options": map[string]any{"r2q": 10, "default": 65535, "direct_qlen": 64}}
	queue := map[string]any{"kind": "fq_codel", "parent": "1:" + minor(n), "options": map[string]any{"limit": 32, "flows": 16, "memory_limit": 32768, "quantum": 1514, "target": 4999, "interval": 99999}}
	class := map[string]any{"kind": "htb", "handle": "1:" + minor(n), "parent": "1:", "options": map[string]any{"rate": 125000, "ceil": 125000, "quantum": 1514, "burst": 1600, "cburst": 1600}}
	key := "dst_ip"
	if up {
		key = "src_ip"
	}
	filter := map[string]any{"kind": "flower", "protocol": "ip", "pref": n, "chain": 0, "options": map[string]any{"handle": n, "classid": "1:" + minor(n), "skip_hw": true, "not_in_hw": true, "keys": map[string]any{"eth_type": "ipv4", key: t.AddressIPv4.Addr().String()}}}
	g := tcGraph{qdisc: []map[string]any{root, queue}, classes: []map[string]any{class}, filters: []map[string]any{filter}}
	if !up {
		g.qdisc = append(g.qdisc, map[string]any{"kind": "ingress", "handle": "ffff:"})
	}
	raw, _ := json.Marshal(g.qdisc)
	g.qdisc, _ = tcList(raw)
	raw, _ = json.Marshal(g.classes)
	g.classes, _ = tcList(raw)
	raw, _ = json.Marshal(g.filters)
	g.filters, _ = tcList(raw)
	return g
}

func tcIngressFixture(d *Driver) []map[string]any {
	return []map[string]any{
		{"protocol": "all", "pref": 1, "kind": "matchall", "chain": 0},
		{"protocol": "all", "pref": 1, "kind": "matchall", "chain": 0, "options": map[string]any{"handle": 1, "not_in_hw": true, "actions": []any{map[string]any{"order": 1, "kind": "mirred", "mirred_action": "redirect", "direction": "egress", "to_dev": d.names.IFB, "control_action": map[string]any{"type": "stolen"}, "index": 1, "ref": 1, "bind": 1}}}},
	}
}
func TestKernelTCForeignAndDirectionChecks(t *testing.T) {
	cfg, target := kernelTarget(t)
	r := targetRecord(target)
	r.Prepared = true
	d := &Driver{cfg: cfg, targets: map[uint16]persistedTarget{2: r}}
	for _, up := range []bool{false, true} {
		g := tcFixture(d, target, up)
		if e := d.verifyTC(g, up, true); e != nil {
			t.Fatal("valid graph rejected", e)
		}
		if e := d.verifyTC(g, !up, true); e == nil {
			t.Fatal("upload/download classifier swapped")
		}
	}
	for _, mode := range []string{"foreignclass", "foreignqdisc", "foreignfilter", "missingqueue", "unboundedqueue"} {
		t.Run(mode, func(t *testing.T) {
			g := tcFixture(d, target, false)
			switch mode {
			case "foreignclass":
				g.classes[0]["handle"] = "1:3"
			case "foreignqdisc":
				g.qdisc[0]["kind"] = "cake"
			case "foreignfilter":
				g.filters[0]["kind"] = "u32"
			case "missingqueue":
				g.qdisc = g.qdisc[:1]
			case "unboundedqueue":
				obj(g.qdisc[1], "options")["memory_limit"] = json.Number("33554432")
			}
			if d.verifyTC(g, false, true) == nil {
				t.Fatal("foreign/unbounded graph accepted")
			}
		})
	}
}
func TestKernelEveryMutationRequiresGuardAndNoPartialGrant(t *testing.T) {
	cfg, target := kernelTarget(t)
	d := &Driver{cfg: cfg}
	for _, call := range []func() error{func() error { return d.EnsureInterface(context.Background(), nil) }, func() error { _, e := d.EnsurePolicy(context.Background(), target, nil); return e }, func() error { return d.Admit(context.Background(), target, ClockSample{}, nil) }, func() error { return d.Block(context.Background(), target, nil) }, func() error { return d.RemovePolicy(context.Background(), target, nil) }, func() error { return d.RenewWatchdog(context.Background(), ClockSample{}, 5*time.Second, nil) }} {
		if e := call(); !errors.Is(e, ErrGuardDenied) {
			t.Fatal("unguarded mutation admitted", e)
		}
	}
	if e := d.BlockInterface(context.Background(), nil); !errors.Is(e, ErrGuardDenied) {
		t.Fatal("unguarded interface closure")
	}
	if e := d.EnsureInterface(context.Background(), func(context.Context) error { return nil }); !errors.Is(e, ErrInvalid) {
		t.Fatal("zero driver did not fail closed", e)
	}
}
