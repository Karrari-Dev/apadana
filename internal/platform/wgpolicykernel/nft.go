package wgpolicykernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type nftState struct {
	exists   bool
	watch    map[string]int64
	admitted map[netip.Addr]int64
}
type ruleDef struct {
	chain, text string
	expr        []any
}

const watchdogSize = 4

func meta(k string) any { return map[string]any{"meta": map[string]any{"key": k}} }
func payload(k string) any {
	return map[string]any{"payload": map[string]any{"protocol": "ip", "field": k}}
}
func match(op string, left, right any) any {
	return map[string]any{"match": map[string]any{"op": op, "left": left, "right": right}}
}
func (d *Driver) rules() []ruleDef {
	devs := []string{d.cfg.Native.Name, d.names.IFB}
	sort.Strings(devs)
	set := map[string]any{"set": devs}
	devText := fmt.Sprintf("{ %q, %q }", devs[0], devs[1])
	drop := map[string]any{"drop": nil}
	return []ruleDef{
		{"from_wg", "meta nfproto != ipv4 drop", []any{match("!=", meta("nfproto"), "ipv4"), drop}},
		{"from_wg", "iifname != @watchdog drop", []any{match("!=", meta("iifname"), "@watchdog"), drop}},
		{"from_wg", "ip saddr != @admitted drop", []any{match("!=", payload("saddr"), "@admitted"), drop}},
		{"to_wg", "meta nfproto != ipv4 drop", []any{match("!=", meta("nfproto"), "ipv4"), drop}},
		{"to_wg", "oifname != @watchdog drop", []any{match("!=", meta("oifname"), "@watchdog"), drop}},
		{"to_wg", "ip daddr != @admitted drop", []any{match("!=", payload("daddr"), "@admitted"), drop}},
		{"input", "iifname " + devText + " jump from_wg", []any{match("==", meta("iifname"), set), map[string]any{"jump": map[string]any{"target": "from_wg"}}}},
		{"output", "oifname " + devText + " jump to_wg", []any{match("==", meta("oifname"), set), map[string]any{"jump": map[string]any{"target": "to_wg"}}}},
		{"forward", "iifname " + devText + " jump from_wg", []any{match("==", meta("iifname"), set), map[string]any{"jump": map[string]any{"target": "from_wg"}}}},
		{"forward", "oifname " + devText + " jump to_wg", []any{match("==", meta("oifname"), set), map[string]any{"jump": map[string]any{"target": "to_wg"}}}},
	}
}
func (d *Driver) nftBase() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", d.names.Table, "apadana:"+d.marker.Owner)
	fmt.Fprintf(&b, "add set inet %s watchdog { type ifname; flags timeout; size %d; }\n", d.names.Table, watchdogSize)
	fmt.Fprintf(&b, "add set inet %s admitted { type ipv4_addr; flags timeout; size %d; }\n", d.names.Table, maxPeers)
	for _, name := range []string{"from_wg", "to_wg"} {
		fmt.Fprintf(&b, "add chain inet %s %s\n", d.names.Table, name)
	}
	for _, name := range []string{"input", "output", "forward"} {
		fmt.Fprintf(&b, "add chain inet %s %s { type filter hook %s priority -150; policy accept; }\n", d.names.Table, name, name)
	}
	for n, r := range d.rules() {
		fmt.Fprintf(&b, "add rule inet %s %s %s comment %q\n", d.names.Table, r.chain, r.text, fmt.Sprintf("%s/r%d", d.marker.Owner, n))
	}
	return []byte(b.String())
}
func nftObjects(raw []byte) ([]map[string]json.RawMessage, error) {
	if len(raw) > 64<<20 {
		return nil, ErrOutputLimit
	}
	if uniqueDocument(raw, 32) != nil {
		return nil, ErrVerify
	}
	var top struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&top) != nil || top.Nftables == nil || len(top.Nftables) > maxPeers+64 {
		return nil, ErrVerify
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, ErrVerify
	}
	for _, o := range top.Nftables {
		if len(o) != 1 {
			return nil, ErrVerify
		}
	}
	return top.Nftables, nil
}
func number(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, e := n.Int64()
	return i, e == nil
}
func object(raw json.RawMessage) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if d.Decode(&m) != nil || m == nil {
		return nil, ErrVerify
	}
	return m, nil
}
func sameJSON(a, b any) bool {
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	return bytes.Equal(ra, rb)
}

func sameFixedDispatchExpr(actual any, expected []any) bool {
	got, ok := actual.([]any)
	if !ok || len(got) != 2 || len(expected) != 2 {
		return false
	}
	wantTop, ok := expected[0].(map[string]any)
	if !ok || len(wantTop) != 1 {
		return false
	}
	wantMatch, ok := wantTop["match"].(map[string]any)
	if !ok || wantMatch["op"] != "==" || (!sameJSON(wantMatch["left"], meta("iifname")) && !sameJSON(wantMatch["left"], meta("oifname"))) {
		return false
	}
	wantRight, ok := wantMatch["right"].(map[string]any)
	if !ok || len(wantRight) != 1 {
		return false
	}
	wantMembers, ok := wantRight["set"].([]string)
	if !ok || len(wantMembers) != 2 || wantMembers[0] == "" || wantMembers[0] == wantMembers[1] {
		return false
	}
	gotTop, ok := got[0].(map[string]any)
	if !ok {
		return false
	}
	gotMatch, ok := gotTop["match"].(map[string]any)
	if !ok {
		return false
	}
	gotRight, ok := gotMatch["right"].(map[string]any)
	if !ok || len(gotRight) != 1 {
		return false
	}
	gotMembers, ok := gotRight["set"].([]any)
	if !ok || len(gotMembers) != 2 {
		return false
	}
	a, aOK := gotMembers[0].(string)
	b, bOK := gotMembers[1].(string)
	if !aOK || !bOK || a == b || !((a == wantMembers[0] && b == wantMembers[1]) || (a == wantMembers[1] && b == wantMembers[0])) {
		return false
	}

	normalizedMatch := make(map[string]any, len(gotMatch))
	for key, value := range gotMatch {
		normalizedMatch[key] = value
	}
	normalizedMatch["right"] = wantRight
	normalizedTop := make(map[string]any, len(gotTop))
	for key, value := range gotTop {
		normalizedTop[key] = value
	}
	normalizedTop["match"] = normalizedMatch
	return sameJSON([]any{normalizedTop, got[1]}, expected)
}
func allowedKeys(m map[string]any, keys ...string) bool {
	for k := range m {
		ok := false
		for _, v := range keys {
			ok = ok || v == k
		}
		if !ok {
			return false
		}
	}
	return true
}
func (d *Driver) parseNFT(raw []byte) (nftState, error) {
	return d.parseNFTComment(raw, "", 0)
}

func (d *Driver) parseNFTComment(raw []byte, nativeComment string, nativeHandle uint64) (nftState, error) {
	state := nftState{watch: map[string]int64{}, admitted: map[netip.Addr]int64{}}
	objects, e := nftObjects(raw)
	if e != nil {
		return state, e
	}
	chains := map[string]bool{}
	sets := map[string]bool{}
	rules := map[string]bool{}
	defs := d.rules()
	for _, o := range objects {
		for kind, value := range o {
			m, e := object(value)
			if e != nil {
				return state, e
			}
			if kind == "metainfo" {
				continue
			}
			if kind == "table" {
				comment, hasComment := m["comment"]
				owner := comment == "apadana:"+d.marker.Owner
				if !hasComment {
					handle, valid := number(m["handle"])
					owner = valid && handle > 0 && uint64(handle) == nativeHandle && nativeComment == "apadana:"+d.marker.Owner
				}
				if state.exists || m["family"] != "inet" || m["name"] != d.names.Table || !owner || !allowedKeys(m, "family", "name", "handle", "comment") {
					return state, ErrConflict
				}
				state.exists = true
				continue
			}
			if m["family"] != "inet" || m["table"] != d.names.Table {
				return state, ErrConflict
			}
			switch kind {
			case "chain":
				name, _ := m["name"].(string)
				if chains[name] {
					return state, ErrVerify
				}
				switch name {
				case "from_wg", "to_wg":
					if !allowedKeys(m, "family", "table", "name", "handle") {
						return state, ErrConflict
					}
				case "input", "output", "forward":
					prio, ok := number(m["prio"])
					if !ok || prio != -150 || m["type"] != "filter" || m["hook"] != name || m["policy"] != "accept" || !allowedKeys(m, "family", "table", "name", "handle", "type", "hook", "prio", "policy") {
						return state, ErrConflict
					}
				default:
					return state, ErrConflict
				}
				chains[name] = true
			case "set":
				name, _ := m["name"].(string)
				if sets[name] || !allowedKeys(m, "family", "table", "name", "handle", "type", "flags", "size", "elem") {
					return state, ErrConflict
				}
				wantType := "ipv4_addr"
				size := int64(maxPeers)
				if name == "watchdog" {
					wantType = "ifname"
					size = watchdogSize
				} else if name != "admitted" {
					return state, ErrConflict
				}
				actualSize, ok := number(m["size"])
				if !ok || actualSize != size || m["type"] != wantType || !sameJSON(m["flags"], []string{"timeout"}) {
					return state, ErrConflict
				}
				sets[name] = true
				if elems, ok := m["elem"]; ok {
					list, ok := elems.([]any)
					if !ok {
						list = []any{elems}
					}
					if len(list) > maxPeers {
						return state, ErrVerify
					}
					for _, item := range list {
						val, expiry, e := element(item)
						if e != nil {
							return state, e
						}
						if name == "watchdog" {
							if val != d.cfg.Native.Name && val != d.names.IFB || expiry < 0 || expiry > 5 {
								return state, ErrConflict
							}
							if _, duplicate := state.watch[val]; duplicate {
								return state, ErrVerify
							}
							state.watch[val] = expiry
						} else {
							a, e := netip.ParseAddr(val)
							if e != nil || !a.Is4() || a.String() != val || !d.cfg.Pool.Contains(a) || a == d.cfg.ServerAddress {
								return state, ErrConflict
							}
							if _, duplicate := state.admitted[a]; duplicate {
								return state, ErrVerify
							}
							state.admitted[a] = expiry
						}
					}
				}
			case "rule":
				comment, _ := m["comment"].(string)
				if rules[comment] || !allowedKeys(m, "family", "table", "chain", "handle", "expr", "comment") {
					return state, ErrConflict
				}
				found := false
				for n, r := range defs {
					if comment == fmt.Sprintf("%s/r%d", d.marker.Owner, n) {
						equalExpr := sameJSON(m["expr"], r.expr)
						if !equalExpr && n >= 6 && n <= 9 {
							equalExpr = sameFixedDispatchExpr(m["expr"], r.expr)
						}
						if m["chain"] != r.chain || !equalExpr {
							return state, ErrConflict
						}
						found = true
						break
					}
				}
				if !found {
					return state, ErrConflict
				}
				rules[comment] = true
			default:
				return state, ErrConflict
			}
		}
	}
	if !state.exists || len(chains) != 5 || len(sets) != 2 || len(rules) != len(defs) {
		return state, ErrVerify
	}
	return state, nil
}

func element(v any) (string, int64, error) {
	if s, ok := v.(string); ok {
		return s, -1, nil
	}
	outer, ok := v.(map[string]any)
	if !ok || len(outer) != 1 {
		return "", 0, ErrVerify
	}
	m, ok := outer["elem"].(map[string]any)
	if !ok || !allowedKeys(m, "val", "timeout", "expires") {
		return "", 0, ErrVerify
	}
	s, ok := m["val"].(string)
	if !ok {
		return "", 0, ErrVerify
	}
	timeout, ok := number(m["timeout"])
	if !ok || timeout < 0 {
		return "", 0, ErrVerify
	}
	expiry := timeout
	if raw, has := m["expires"]; has {
		var valid bool
		expiry, valid = number(raw)
		if !valid || expiry < 0 || expiry > timeout {
			return "", 0, ErrVerify
		}
	}
	return s, expiry, nil
}
func (d *Driver) nftRead(ctx context.Context) (nftState, error) {
	raw, e := d.read(ctx, "nft", "-j", "-y", "list", "table", "inet", d.names.Table)
	if e != nil {
		return nftState{}, e
	}
	state, parseErr := d.parseNFT(raw)
	if parseErr == nil || d.tableComment == nil {
		return state, parseErr
	}

	objects, err := nftObjects(raw)
	if err != nil {
		return nftState{}, err
	}
	for _, entry := range objects {
		value, table := entry["table"]
		if !table {
			continue
		}
		m, err := object(value)
		if err != nil || m["family"] != "inet" || m["name"] != d.names.Table {
			return nftState{}, ErrConflict
		}
		if _, present := m["comment"]; present {
			return nftState{}, parseErr
		}
		handle, valid := number(m["handle"])
		if !valid || handle < 1 {
			return nftState{}, ErrVerify
		}
		comment, err := d.tableComment(ctx, "inet", d.names.Table, uint64(handle))
		if err != nil {
			return nftState{}, ErrVerify
		}
		if d.closedFlag.Load() || ctx.Err() != nil || d.identity(ctx) != nil {
			return nftState{}, ErrIdentity
		}
		return d.parseNFTComment(raw, comment, uint64(handle))
	}
	return nftState{}, parseErr
}
func (d *Driver) nftExists(ctx context.Context) (bool, error) {
	raw, e := d.read(ctx, "nft", "-j", "list", "tables")
	if e != nil {
		return false, e
	}
	objects, e := nftObjects(raw)
	if e != nil {
		return false, e
	}
	found := false
	for _, o := range objects {
		if val, ok := o["table"]; ok {
			m, e := object(val)
			if e != nil {
				return false, e
			}
			if m["name"] == d.names.Table && m["family"] == "inet" {
				found = true
			}
		}
	}
	return found, nil
}
func (d *Driver) noOffload(ctx context.Context) error {
	raw, e := d.read(ctx, "nft", "-j", "list", "ruleset")
	if e != nil {
		return e
	}
	objects, e := nftObjects(raw)
	if e != nil {
		return e
	}
	for _, o := range objects {
		if _, ok := o["flowtable"]; ok {
			return ErrUnsupported
		}
	}
	return nil
}
func (d *Driver) admissionInput(a netip.Addr, present bool, ttlMS int64) []byte {
	var b strings.Builder
	if present {
		fmt.Fprintf(&b, "delete element inet %s admitted { %s }\n", d.names.Table, a)
	}
	if ttlMS != 0 {
		suffix := ""
		if ttlMS > 0 {
			suffix = " timeout " + nftTimeout(ttlMS)
		}
		fmt.Fprintf(&b, "add element inet %s admitted { %s%s }\n", d.names.Table, a, suffix)
	}
	return []byte(b.String())
}

func nftTimeout(ms int64) string {
	if ms <= 99999999 {
		return strconv.FormatInt(ms, 10) + "ms"
	}
	var b strings.Builder
	for _, unit := range [...]struct {
		ms     int64
		suffix string
	}{{86400000, "d"}, {3600000, "h"}, {60000, "m"}, {1000, "s"}, {1, "ms"}} {
		if n := ms / unit.ms; n != 0 {
			b.WriteString(strconv.FormatInt(n, 10))
			b.WriteString(unit.suffix)
			ms %= unit.ms
		}
	}
	return b.String()
}

func (d *Driver) validateAdmissions(s nftState) error {
	owned := make(map[netip.Addr]bool, len(d.targets))
	for _, record := range d.targets {
		prefix, err := netip.ParsePrefix(record.Address)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() != 32 {
			return ErrStorage
		}
		if owned[prefix.Addr()] {
			return ErrConflict
		}
		owned[prefix.Addr()] = true
	}
	for addr := range s.admitted {
		if !owned[addr] {
			return ErrConflict
		}
	}
	return nil
}
