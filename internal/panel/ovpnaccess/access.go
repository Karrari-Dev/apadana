package ovpnaccess

import "apadana.local/apadana/internal/protocols/openvpn"

func Closed(limit openvpn.Limit, upload, download int64) (bool, error) {
	return openvpn.LimitClosed(limit, upload, download)
}
