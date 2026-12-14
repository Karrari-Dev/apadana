package localnode

import (
	"path/filepath"

	"apadana.local/apadana/internal/panel/ocservservice"
)

func ocservDir(journal string) (string, bool) {
	if journal == "" || !filepath.IsAbs(journal) {
		return "", false
	}
	dir := filepath.Join(filepath.Dir(filepath.Clean(journal)), "ocserv")
	if !ocservservice.Owned(dir) || filepath.Clean(dir) == filepath.Clean(journal) {
		return "", false
	}
	return dir, true
}
