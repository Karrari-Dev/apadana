package localnode

import (
	"path/filepath"

	"apadana.local/apadana/internal/protocols/l2tp"
)

func l2tpDir(journal string) (string, bool) {
	if journal == "" || !filepath.IsAbs(journal) {
		return "", false
	}
	dir := filepath.Join(filepath.Dir(filepath.Clean(journal)), "l2tp")
	if filepath.Clean(dir) != l2tp.ProductDirectory || filepath.Clean(dir) == filepath.Clean(journal) {
		return "", false
	}
	return dir, true
}
