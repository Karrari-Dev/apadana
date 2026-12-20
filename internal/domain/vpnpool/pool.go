package vpnpool

import "net/netip"

var (
	PanelOpenVPN    = netip.MustParsePrefix("10.71.0.0/16")
	PanelAnyConnect = netip.MustParsePrefix("10.72.0.0/16")
	PanelL2TP       = netip.MustParsePrefix("10.73.0.0/16")
	NodeOpenVPN     = netip.MustParsePrefix("10.74.0.0/16")
	NodeAnyConnect  = netip.MustParsePrefix("10.75.0.0/16")
	NodeL2TP        = netip.MustParsePrefix("10.76.0.0/16")
	Probe           = netip.MustParsePrefix("10.77.0.0/16")
	PanelOpenVPNTCP = netip.MustParsePrefix("10.78.0.0/16")
	NodeOpenVPNTCP  = netip.MustParsePrefix("10.79.0.0/16")
)

const MaxClients = 65534

func Reserved() []netip.Prefix {
	return []netip.Prefix{PanelOpenVPN, PanelAnyConnect, PanelL2TP, NodeOpenVPN, NodeAnyConnect, NodeL2TP, Probe, PanelOpenVPNTCP, NodeOpenVPNTCP}
}

func CommonLAN() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/16"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("10.8.0.0/16"),
		netip.MustParsePrefix("10.10.0.0/16"),
		netip.MustParsePrefix("10.100.0.0/16"),
		netip.MustParsePrefix("10.255.0.0/16"),
	}
}

func Network(p netip.Prefix) string {
	return p.Addr().String()
}

func Mask(p netip.Prefix) string {
	b := p.Bits()
	var m [4]byte
	for i := 0; i < 4; i++ {
		switch {
		case b >= 8:
			m[i] = 255
			b -= 8
		case b > 0:
			m[i] = byte(0xff << (8 - b))
			b = 0
		}
	}
	return netip.AddrFrom4(m).String()
}

func Gateway(p netip.Prefix) netip.Addr {
	return p.Addr().Next()
}

func FirstClient(p netip.Prefix) netip.Addr {
	return p.Addr().Next().Next()
}

func LastClient(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 2
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n += host
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

func HostIndex(address string) (uint32, bool) {
	a, err := netip.ParseAddr(address)
	if err != nil || !a.Is4() || a.String() != address {
		return 0, false
	}
	b := a.As4()
	index := uint32(b[2])<<8 | uint32(b[3])
	if index < 2 || index > MaxClients {
		return 0, false
	}
	return index, true
}

func Contains(p netip.Prefix, address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Is4() && p.Contains(a)
}
