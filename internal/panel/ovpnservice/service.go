package ovpnservice

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"path/filepath"
	"strings"
	"sync"

	"apadana.local/apadana/internal/protocols/openvpn"
)

const Directory = "/var/lib/apadana/openvpn"

func Listen() openvpn.Settings {
	return openvpn.Settings{Address: "0.0.0.0", Port: 41194, Device: "apovpn0", Network: vpnpool.Network(vpnpool.PanelOpenVPN), Mask: vpnpool.Mask(vpnpool.PanelOpenVPN)}
}

var (
	attachMu sync.Mutex
	attached openvpn.Limiter
)

func Attached() openvpn.Limiter {
	attachMu.Lock()
	defer attachMu.Unlock()
	return attached
}

func setAttached(service openvpn.Limiter) {
	attachMu.Lock()
	attached = service
	attachMu.Unlock()
}

func clearAttached(service openvpn.Limiter) {
	attachMu.Lock()
	if attached == service {
		attached = nil
	}
	attachMu.Unlock()
}

func Owned(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n#\"'") {
		return false
	}
	slash := filepath.ToSlash(filepath.Clean(dir))
	return slash != "/etc/openvpn" && !strings.HasPrefix(slash, "/etc/openvpn/") && !strings.Contains(slash, "/etc/openvpn/")
}
