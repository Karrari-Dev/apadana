package install

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
)

func validateRoutes(raw []byte, s WireGuardSpec, owned, requireConnected bool) error {
	if !s.Pool.IsValid() || !s.Pool.Addr().Is4() || s.Pool != s.Pool.Masked() || s.Pool.Bits() < 16 || s.Pool.Bits() > 30 || !s.ServerAddress.Is4() {
		return ErrInvalid
	}
	if len(raw) > 4<<20 {
		return ErrNetwork
	}
	type route struct {
		Dst, Dev, Type, Protocol, Scope string
		PrefSrc                         string `json:"prefsrc"`
		Table                           any
	}
	var routes []json.RawMessage
	if json.Unmarshal(raw, &routes) != nil {
		return ErrNetwork
	}
	first := s.Pool.Addr().As4()
	last := first
	binary.BigEndian.PutUint32(last[:], binary.BigEndian.Uint32(first[:])|((1<<uint(32-s.Pool.Bits()))-1))
	broadcast := netip.AddrFrom4(last)
	seen := map[string]bool{}
	main := func(t any) bool { return t == nil || t == "main" || t == float64(254) }
	local := func(t any) bool { return t == "local" || t == float64(255) }
	for _, row := range routes {
		var r route
		if json.Unmarshal(row, &r) != nil {
			return ErrNetwork
		}
		if r.Dst == "" || r.Dst == "default" || r.Dst == "0.0.0.0/0" {
			continue
		}
		p, e := netip.ParsePrefix(r.Dst)
		if e != nil {
			a, ae := netip.ParseAddr(r.Dst)
			if ae != nil || !a.Is4() {
				return ErrNetwork
			}
			p = netip.PrefixFrom(a, 32)
		}
		if !s.Pool.Overlaps(p) {
			continue
		}
		if !nativeFields(row, "dst", "dev", "type", "protocol", "scope", "prefsrc", "table", "flags") || !owned || r.Dev != interfaceNameOwned || r.Protocol != "kernel" || r.PrefSrc != s.ServerAddress.String() {
			return ErrConflict
		}
		kind := ""
		switch {
		case main(r.Table) && p == s.Pool && (r.Type == "" || r.Type == "unicast") && r.Scope == "link":
			kind = "connected"
		case local(r.Table) && p.Bits() == 32 && p.Addr() == s.ServerAddress && r.Type == "local" && r.Scope == "host":
			kind = "local"
		case local(r.Table) && p.Bits() == 32 && (p.Addr() == s.Pool.Addr() || p.Addr() == broadcast) && r.Type == "broadcast" && r.Scope == "link":
			kind = "broadcast:" + p.String()
		default:
			return ErrConflict
		}
		if seen[kind] {
			return ErrConflict
		}
		seen[kind] = true
	}
	if requireConnected && !seen["connected"] {
		return ErrDrift
	}
	return nil
}
