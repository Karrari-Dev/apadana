//go:build linux

package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallLinuxTrustedToolRefusesSetID(t *testing.T) {
	for _, c := range []struct {
		name string
		mode os.FileMode
	}{{"setuid", 0755 | os.ModeSetuid}, {"setgid", 0755 | os.ModeSetgid}} {
		t.Run(c.name, func(t *testing.T) {
			dir := installFileFixture(t)
			p := filepath.Join(dir, "synthetic-not-a-product")
			if os.WriteFile(p, []byte{0x7f, 'E', 'L', 'F'}, 0755) != nil || os.Chmod(p, c.mode) != nil {
				t.Fatal("synthetic metadata fixture")
			}
			f, e := trustedExecutable(p)
			if f != nil {
				f.Close()
			}
			if e == nil {
				t.Fatal("set-ID executable accepted")
			}
		})
	}
}

func TestInstallPackagesAcceptSecurityPatchesButRequireInstalledStatus(t *testing.T) {
	packages := []string{"postgresql-14", "nftables"}
	if !installedPackages([]byte("postgresql-14\tinstall ok installed\nnftables\tinstall ok installed\n"), packages) {
		t.Fatal("installed distro dependencies rejected")
	}
	for _, raw := range []string{
		"postgresql-14\tdeinstall ok config-files\nnftables\tinstall ok installed\n",
		"postgresql-14\tinstall ok installed\n",
		"postgresql-14\tinstall ok installed\npostgresql-14\tinstall ok installed\n",
	} {
		if installedPackages([]byte(raw), packages) {
			t.Fatal("missing, duplicate or uninstalled package accepted")
		}
	}
}
