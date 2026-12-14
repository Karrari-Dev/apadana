//go:build linux

package localnode

import (
	"os"
	"os/exec"

	"apadana.local/apadana/internal/protocols/l2tp"
	"apadana.local/apadana/internal/protocols/ocserv"
)

func prepareInstalledProtocols(journal string) {
	if journal == "" || os.Geteuid() != 0 {
		return
	}
	if dir, ok := ocservDir(journal); ok {
		if _, err := exec.LookPath("ocserv"); err == nil && !ocservReady(dir) {
			_ = ocserv.PrepareProduct(dir)
		}
	}
	if dir, ok := l2tpDir(journal); ok {
		if _, err := exec.LookPath("xl2tpd"); err == nil && !l2tp.Ready(dir) {
			_ = l2tp.PrepareProduct(dir)
		}
	}
}
