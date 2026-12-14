package localnode

import (
	"path/filepath"

	"apadana.local/apadana/internal/panel/ovpnservice"
)

func openVPNDir(journal string) (string, bool) {
	if journal == "" || !filepath.IsAbs(journal) {
		return "", false
	}
	dir := filepath.Join(filepath.Dir(filepath.Clean(journal)), "openvpn")
	if !ovpnservice.Owned(dir) || filepath.Clean(dir) == filepath.Clean(journal) {
		return "", false
	}
	return dir, true
}
