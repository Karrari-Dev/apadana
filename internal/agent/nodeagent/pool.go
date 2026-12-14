package nodeagent

import (
	"net/netip"

	"apadana.local/apadana/internal/protocols/wireguard"
)

func parseNodePool(raw string) (netip.Prefix, error) {
	pool, err := netip.ParsePrefix(raw)
	if err != nil || !pool.IsValid() || !pool.Addr().Is4() || pool.Bits() != 16 || pool != pool.Masked() {
		return netip.Prefix{}, errString("wireguard pool is invalid")
	}
	return pool, nil
}

func nextClientAddress(pool netip.Prefix, used map[string]bool) (netip.Addr, error) {
	if len(used) >= wireguard.MaxPeersPerInterface {
		return netip.Addr{}, errString("wireguard pool is full")
	}
	server := pool.Addr().Next()
	end := lastIPv4(pool)
	if !server.IsValid() || !pool.Contains(server) || server == end {
		return netip.Addr{}, errString("wireguard pool is invalid")
	}
	for addr := server.Next(); addr.IsValid() && pool.Contains(addr) && addr != end; addr = addr.Next() {
		if !used[addr.String()] {
			return addr, nil
		}
	}
	return netip.Addr{}, errString("wireguard pool is full")
}

func lastIPv4(pool netip.Prefix) netip.Addr {
	b := pool.Addr().As4()
	bits := 32 - pool.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << bits) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
