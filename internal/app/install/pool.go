package install

import (
	"net/netip"

	"apadana.local/apadana/internal/domain/vpnpool"
)

var reservedInstallPools = vpnpool.Reserved()

func installedWireGuard(spec WireGuardSpec) (WireGuardSpec, error) {
	pool := spec.Pool
	if !pool.IsValid() || !pool.Addr().Is4() || pool != pool.Masked() || pool.Bits() < 16 || pool.Bits() > 30 {
		return WireGuardSpec{}, ErrInvalid
	}
	wide := netip.PrefixFrom(pool.Addr(), 16).Masked()
	if !wide.Contains(spec.ServerAddress) || spec.ServerAddress == wide.Addr() || spec.ServerAddress == lastAddress(wide) {
		return WireGuardSpec{}, ErrInvalid
	}
	for _, reserved := range reservedInstallPools {
		if wide.Overlaps(reserved) {
			return WireGuardSpec{}, ErrInvalid
		}
	}
	spec.Pool = wide
	return spec, nil
}

func registeredWireGuard(spec WireGuardSpec, maintenance bool) (WireGuardSpec, error) {
	if maintenance {
		return spec, nil
	}
	return installedWireGuard(spec)
}
