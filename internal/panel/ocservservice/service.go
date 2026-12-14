package ocservservice

import (
	"path/filepath"
	"strings"
	"sync"

	"apadana.local/apadana/internal/protocols/ocserv"
)

const Directory = "/var/lib/apadana/ocserv"

func Listen() ocserv.Settings {
	return ocserv.ProductSettings()
}

var (
	attachMu sync.Mutex
	attached ocserv.Limiter
)

func Attached() ocserv.Limiter {
	attachMu.Lock()
	defer attachMu.Unlock()
	return attached
}

func setAttached(service ocserv.Limiter) {
	attachMu.Lock()
	attached = service
	attachMu.Unlock()
}

func clearAttached(service ocserv.Limiter) {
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
	slash := strings.TrimRight(filepath.ToSlash(filepath.Clean(dir)), "/")
	for _, banned := range []string{"/var/lib/apadana/openvpn", "/etc/ocserv", "/etc/openvpn"} {
		if slash == banned || strings.HasPrefix(slash, banned+"/") {
			return false
		}
	}
	return true
}
