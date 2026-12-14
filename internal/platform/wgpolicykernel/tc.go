package wgpolicykernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/platform/wgnative"
)

type tcGraph struct{ qdisc, classes, filters []map[string]any }

func tcList(raw []byte) ([]map[string]any, error) {
	if len(raw) > 64<<20 {
		return nil, ErrOutputLimit
	}
	if uniqueDocument(raw, 32) != nil {
		return nil, ErrVerify
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var items []map[string]any
	if d.Decode(&items) != nil || len(items) > maxPeers*3+16 {
		return nil, ErrVerify
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, ErrVerify
	}
	return items, nil
}
func (d *Driver) tcRead(ctx context.Context, dev string) (tcGraph, error) {
	var graph tcGraph
	for _, part := range []struct {
		name string
		out  *[]map[string]any
	}{{"qdisc", &graph.qdisc}, {"class", &graph.classes}, {"filter", &graph.filters}} {
		if part.name == "class" && d.classRead != nil {
			var e error
			*part.out, e = d.classRead(ctx, dev)
			if e != nil {
				return graph, e
			}
			continue
		}
		args := []string{"-j", part.name, "show", "dev", dev}
		if part.name == "filter" {
			args = append(args, "parent", "1:")
		}
		raw, e := d.read(ctx, "tc", args...)
		if e != nil {
			return graph, e
		}

		if part.name == "class" && len(raw) == 0 {
			*part.out = []map[string]any{}
			continue
		}
		*part.out, e = tcList(raw)
		if e != nil {
			return graph, e
		}
		if part.name == "filter" {
			*part.out, e = tcFilterRecords(*part.out, "flower", "ip")
			if e != nil {
				return graph, e
			}
		}
	}
	return graph, nil
}

func tcFilterRecords(items []map[string]any, kind, protocol string) ([]map[string]any, error) {
	if items == nil || (kind != "flower" || protocol != "ip") && (kind != "matchall" || protocol != "all") {
		return nil, ErrVerify
	}
	out := make([]map[string]any, 0, len(items))
	seen := make(map[int64]bool)
	headerValid := func(item map[string]any) bool {
		pref, ok := number(item["pref"])
		return ok && pref > 0 && pref < 65535 && item["kind"] == kind && item["protocol"] == protocol && tcNumberMatch(item["chain"], 0) && allowedKeys(item, "kind", "protocol", "pref", "chain", "options")
	}
	for i := 0; i < len(items); i++ {
		item := items[i]
		if !headerValid(item) {
			return nil, ErrConflict
		}
		if _, detail := item["options"]; !detail {
			if len(item) != 4 || i+1 == len(items) {
				return nil, ErrConflict
			}
			i++
			next := items[i]
			if !headerValid(next) || len(next) != 5 {
				return nil, ErrConflict
			}
			for _, key := range []string{"kind", "protocol", "pref", "chain"} {
				if !sameJSON(item[key], next[key]) {
					return nil, ErrConflict
				}
			}
			item = next
		}
		options, ok := item["options"].(map[string]any)
		pref, _ := number(item["pref"])
		if len(item) != 5 || !ok || len(options) == 0 || seen[pref] || len(out) >= maxPeers {
			return nil, ErrConflict
		}
		seen[pref] = true
		out = append(out, item)
	}
	return out, nil
}

func tcNumberMatch(value any, want int64) bool {
	got, ok := number(value)
	return ok && got == want
}
func emptyTC(g tcGraph) bool {
	if len(g.classes) != 0 || len(g.filters) != 0 || len(g.qdisc) > 1 {
		return false
	}
	if len(g.qdisc) == 0 {
		return true
	}
	q := g.qdisc[0]
	return (q["kind"] == "noqueue" || q["kind"] == "noop") && q["root"] == true && q["handle"] == "0:"
}
func obj(m map[string]any, key string) map[string]any { v, _ := m[key].(map[string]any); return v }
func integer(v any) (int64, bool) {
	if s, ok := v.(string); ok {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base = 0
		}
		i, e := strconv.ParseInt(s, base, 64)
		return i, e == nil
	}
	return number(v)
}
func uintMatch(v any, want int64) bool { got, ok := integer(v); return ok && got == want }
func classMinor(s string) (uint16, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || parts[0] != "1" || parts[1] == "" {
		return 0, false
	}
	v, e := strconv.ParseUint(parts[1], 16, 16)
	return uint16(v), e == nil && v > 0 && v < 65535
}
func speed(t Target) int64 {
	p := t.Policy.Spec().SpeedKbps
	if p == nil {
		return 0
	}
	return *p
}
func burst(kbps int64) int64 {
	v := kbps * 1000 / 8 / 100
	if v < 1600 {
		return 1600
	}
	return v
}
func classMatches(m map[string]any, t Target, n uint16) bool {
	if m["kind"] != "htb" || m["handle"] != "1:"+minor(n) || m["parent"] != "1:" {
		return false
	}
	if native, ok := m["native_htb"].(tcHTBParameters); ok {
		return native.matches(speed(t))
	}
	o := obj(m, "options")
	rate := speed(t) * 1000 / 8
	b, ok := integer(o["burst"])
	cb, cok := integer(o["cburst"])
	return speed(t) > 0 && uintMatch(o["rate"], rate) && uintMatch(o["ceil"], rate) && uintMatch(o["quantum"], 1514) && ok && cok && b >= burst(speed(t)) && b <= burst(speed(t))+1024 && cb >= 1600 && cb <= 2624
}
func queueMatches(m map[string]any, n uint16) bool {
	o := obj(m, "options")
	return m["kind"] == "fq_codel" && m["parent"] == "1:"+minor(n) && uintMatch(o["limit"], 32) && uintMatch(o["flows"], 16) && uintMatch(o["memory_limit"], 32768) && uintMatch(o["quantum"], 1514) && uintMatch(o["target"], codelReadbackMicros(5000)) && uintMatch(o["interval"], codelReadbackMicros(100000))
}

func codelReadbackMicros(us int64) int64 { return ((us * 1000 >> 10) << 10) / 1000 }

type tcHTBParameters struct {
	rate, ceil                                uint64
	buffer, cbuffer, quantum, level, priority uint32
	linklayer, ceilLinklayer                  byte
	overhead, ceilOverhead, mpu, ceilMPU      uint16
}

func htbBufferTicks(rate, size uint64) (uint32, bool) {
	if rate == 0 {
		return 0, false
	}

	ticks := math.Ceil((1000000 * (float64(size) / float64(rate))) * 15.625)
	if ticks > float64(^uint32(0)) {
		return ^uint32(0), true
	}
	return uint32(ticks), true
}

func htbLegacyBufferTicks(rate, size uint64) (uint32, bool) {
	if rate == 0 || size > uint64(^uint32(0)) {
		return 0, false
	}

	micros := 1000000 * (float64(size) / float64(rate))
	if micros >= float64(uint64(1)<<32) {
		return 0, false
	}
	ticks := float64(uint32(micros)) * 15.625
	if ticks >= float64(uint64(1)<<32) {
		return 0, false
	}
	return uint32(ticks), true
}
func (p tcHTBParameters) matches(kbps int64) bool {
	if kbps <= 0 || uint64(kbps) > (^uint64(0)>>1)/1000 {
		return false
	}
	rate := uint64(kbps) * 1000 / 8
	b, ok := htbBufferTicks(rate, uint64(burst(kbps)))
	cb, cok := htbBufferTicks(rate, 1600)
	lb, lok := htbLegacyBufferTicks(rate, uint64(burst(kbps)))
	lcb, lcok := htbLegacyBufferTicks(rate, 1600)

	pair := ok && cok && p.buffer == b && p.cbuffer == cb || lok && lcok && p.buffer == lb && p.cbuffer == lcb
	return pair && p.rate == rate && p.ceil == rate && p.quantum == 1514 && p.level == 0 && p.priority == 0 && p.linklayer == 1 && p.ceilLinklayer == 1 && p.overhead == 0 && p.ceilOverhead == 0 && p.mpu == 0 && p.ceilMPU == 0
}
func filterMatches(m map[string]any, t Target, n uint16, up bool) bool {
	if m["kind"] != "flower" || m["protocol"] != "ip" || !tcNumberMatch(m["pref"], int64(n)) || !tcNumberMatch(m["chain"], 0) || !allowedKeys(m, "kind", "protocol", "pref", "chain", "options") {
		return false
	}
	o := obj(m, "options")
	if o["classid"] != "1:"+minor(n) || o["skip_hw"] != true || o["not_in_hw"] != true || !tcNumberMatch(o["handle"], int64(n)) || !allowedKeys(o, "handle", "classid", "keys", "skip_hw", "not_in_hw") {
		return false
	}
	keys := obj(o, "keys")
	key := "dst_ip"
	if up {
		key = "src_ip"
	}
	a := t.AddressIPv4.Addr().String()
	v, _ := keys[key].(string)
	return (v == a || v == a+"/32") && keys["eth_type"] == "ipv4" && allowedKeys(keys, "eth_type", key)
}
func (d *Driver) verifyTC(g tcGraph, up bool, requireComplete bool) error {
	roots := 0
	ingresses := 0
	classes := map[uint16]bool{}
	queues := map[uint16]bool{}
	filters := map[uint16]bool{}
	for _, q := range g.qdisc {
		if q["root"] == true {
			if q["kind"] != "htb" || q["handle"] != "1:" {
				return ErrConflict
			}
			o := obj(q, "options")
			if !uintMatch(o["r2q"], 10) || !uintMatch(o["default"], 65535) || !uintMatch(o["direct_qlen"], 64) || o["offload"] == true {
				return ErrConflict
			}
			roots++
			continue
		}
		if q["kind"] == "ingress" {
			if up || q["handle"] != "ffff:" {
				return ErrConflict
			}
			ingresses++
			continue
		}
		parent, _ := q["parent"].(string)
		n, ok := classMinor(parent)
		r, owned := d.targets[n]
		if !ok || !owned || queues[n] || !queueMatches(q, n) {
			return ErrConflict
		}
		queues[n] = true
		_ = r
	}
	if roots != 1 || ingresses > 1 || requireComplete && !up && ingresses != 1 {
		return ErrVerify
	}
	for _, c := range g.classes {
		h, _ := c["handle"].(string)
		n, ok := classMinor(h)
		r, owned := d.targets[n]
		if !ok || !owned || classes[n] {
			return ErrConflict
		}
		current, e := decodeRecord(r)
		if e != nil {
			return e
		}
		valid := classMatches(c, current, n)
		if !valid && !r.Prepared && r.Previous != nil {
			previous, e := decodeRecord(*r.Previous)
			valid = e == nil && classMatches(c, previous, n)
		}
		if !valid {
			return ErrConflict
		}
		classes[n] = true
	}
	for _, f := range g.filters {
		pref, ok := integer(f["pref"])
		if !ok || pref < 1 || pref >= 65535 {
			return ErrConflict
		}
		n := uint16(pref)
		r, owned := d.targets[n]
		if !owned || filters[n] {
			return ErrConflict
		}
		current, e := decodeRecord(r)
		if e != nil {
			return e
		}
		valid := filterMatches(f, current, n, up)
		if !valid && !r.Prepared && r.Previous != nil {
			previous, e := decodeRecord(*r.Previous)
			valid = e == nil && filterMatches(f, previous, n, up)
		}
		if !valid {
			return ErrConflict
		}
		filters[n] = true
	}
	if requireComplete {
		for n, r := range d.targets {
			if !r.Prepared {
				continue
			}
			t, e := decodeRecord(r)
			if e != nil {
				return e
			}
			finite := speed(t) > 0
			if classes[n] != finite || queues[n] != finite || filters[n] != finite {
				return ErrVerify
			}
		}
	}
	return nil
}
func (d *Driver) tcMutation(ctx context.Context, g wgnative.MutationGuard, args ...string) error {
	return d.effect(ctx, execRequest{tool: "tc", args: args}, g)
}
func (d *Driver) rootTC(ctx context.Context, dev string, g wgnative.MutationGuard) error {
	return d.tcMutation(ctx, g, "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "ffff", "r2q", "10", "direct_qlen", "64")
}
func (d *Driver) prepareSpeed(ctx context.Context, t Target, n uint16, g wgnative.MutationGuard) error {
	for _, dev := range []struct {
		name string
		up   bool
	}{{d.cfg.Native.Name, false}, {d.names.IFB, true}} {
		graph, e := d.tcRead(ctx, dev.name)
		if e != nil {
			return e
		}
		if e = d.verifyTC(graph, dev.up, false); e != nil {
			return e
		}
		class, queue, filter := false, false, false
		for _, o := range graph.classes {
			class = class || o["handle"] == "1:"+minor(n)
		}
		for _, o := range graph.qdisc {
			queue = queue || o["parent"] == "1:"+minor(n)
		}
		for _, o := range graph.filters {
			filter = filter || uintMatch(o["pref"], int64(n))
		}
		if speed(t) == 0 {
			if filter {
				if e = d.tcMutation(ctx, g, "filter", "del", "dev", dev.name, "parent", "1:", "protocol", "ip", "pref", strconv.Itoa(int(n))); e != nil {
					return e
				}
			}
			if queue {
				if e = d.tcMutation(ctx, g, "qdisc", "del", "dev", dev.name, "parent", "1:"+minor(n)); e != nil {
					return e
				}
			}
			if class {
				if e = d.tcMutation(ctx, g, "class", "del", "dev", dev.name, "classid", "1:"+minor(n)); e != nil {
					return e
				}
			}
			continue
		}
		if e = d.tcMutation(ctx, g, "class", "replace", "dev", dev.name, "parent", "1:", "classid", "1:"+minor(n), "htb", "rate", fmt.Sprint(speed(t))+"kbit", "ceil", fmt.Sprint(speed(t))+"kbit", "burst", fmt.Sprint(burst(speed(t))), "cburst", "1600", "quantum", "1514"); e != nil {
			return e
		}
		if !queue {
			if e = d.tcMutation(ctx, g, "qdisc", "add", "dev", dev.name, "parent", "1:"+minor(n), "fq_codel", "limit", "32", "flows", "16", "memory_limit", "32768", "quantum", "1514", "target", "5ms", "interval", "100ms"); e != nil {
				return e
			}
		}
		matchKey := "dst_ip"
		if dev.up {
			matchKey = "src_ip"
		}
		if e = d.tcMutation(ctx, g, "filter", "replace", "dev", dev.name, "parent", "1:", "protocol", "ip", "pref", strconv.Itoa(int(n)), "handle", "0x"+minor(n), "flower", "skip_hw", matchKey, t.AddressIPv4.String(), "classid", "1:"+minor(n)); e != nil {
			return e
		}
	}
	return nil
}

func (d *Driver) ingressRead(ctx context.Context) (bool, error) {
	raw, e := d.read(ctx, "tc", "-j", "filter", "show", "dev", d.cfg.Native.Name, "parent", "ffff:")
	if e != nil {
		return false, e
	}
	items, e := tcList(raw)
	if e != nil {
		return false, e
	}
	items, e = tcFilterRecords(items, "matchall", "all")
	if e != nil {
		return false, e
	}
	if len(items) == 0 {
		return false, nil
	}
	if len(items) != 1 {
		return false, ErrConflict
	}
	f := items[0]
	o := obj(f, "options")
	actions, ok := o["actions"].([]any)
	handle, handleOK := number(o["handle"])

	skip, hasSkip := o["skip_hw"]
	if !tcNumberMatch(f["pref"], 1) || !handleOK || handle < 1 || handle > 4294967295 || o["not_in_hw"] != true || hasSkip && skip != true || !allowedKeys(o, "handle", "skip_hw", "not_in_hw", "actions") || !ok || len(actions) != 1 {
		return false, ErrConflict
	}
	a, ok := actions[0].(map[string]any)
	if !ok || a["kind"] != "mirred" || a["mirred_action"] != "redirect" || a["direction"] != "egress" || a["to_dev"] != d.names.IFB || !tcNumberMatch(a["order"], 1) || !tcNumberMatch(a["ref"], 1) || !tcNumberMatch(a["bind"], 1) || !allowedKeys(a, "order", "kind", "mirred_action", "direction", "to_dev", "control_action", "index", "ref", "bind") {
		return false, ErrConflict
	}
	index, validIndex := number(a["index"])
	control := obj(a, "control_action")
	if !validIndex || index < 1 || index > 4294967295 || len(control) != 1 || control["type"] != "stolen" {
		return false, ErrConflict
	}
	return true, nil
}

type tcPresence struct {
	class, queue, filter map[uint16]bool
}

func presence(g tcGraph) tcPresence {
	p := tcPresence{class: map[uint16]bool{}, queue: map[uint16]bool{}, filter: map[uint16]bool{}}
	for _, o := range g.classes {
		if h, _ := o["handle"].(string); strings.HasPrefix(h, "1:") {
			if n, ok := classMinor(h); ok {
				p.class[n] = true
			}
		}
	}
	for _, o := range g.qdisc {
		if h, _ := o["parent"].(string); strings.HasPrefix(h, "1:") {
			if n, ok := classMinor(h); ok {
				p.queue[n] = true
			}
		}
	}
	for _, o := range g.filters {
		if pref, ok := integer(o["pref"]); ok && pref >= 1 && pref < 65535 {
			p.filter[uint16(pref)] = true
		}
	}
	return p
}

func (p tcPresence) complete(n uint16) bool {
	return p.class[n] && p.queue[n] && p.filter[n]
}

func speedScript(w *bytes.Buffer, dev string, up bool, n uint16, t Target, p tcPresence) {
	if speed(t) == 0 {
		if p.filter[n] {
			fmt.Fprintf(w, "filter del dev %s parent 1: protocol ip pref %d\n", dev, n)
		}
		if p.queue[n] {
			fmt.Fprintf(w, "qdisc del dev %s parent 1:%s\n", dev, minor(n))
		}
		if p.class[n] {
			fmt.Fprintf(w, "class del dev %s classid 1:%s\n", dev, minor(n))
		}
		return
	}
	rate := speed(t)
	fmt.Fprintf(w, "class replace dev %s parent 1: classid 1:%s htb rate %dkbit ceil %dkbit burst %d cburst 1600 quantum 1514\n", dev, minor(n), rate, rate, burst(rate))
	if !p.queue[n] {
		fmt.Fprintf(w, "qdisc add dev %s parent 1:%s fq_codel limit 32 flows 16 memory_limit 32768 quantum 1514 target 5ms interval 100ms\n", dev, minor(n))
	}
	key := "dst_ip"
	if up {
		key = "src_ip"
	}
	fmt.Fprintf(w, "filter replace dev %s parent 1: protocol ip pref %d handle 0x%s flower skip_hw %s %s classid 1:%s\n", dev, n, minor(n), key, t.AddressIPv4.String(), minor(n))
}
