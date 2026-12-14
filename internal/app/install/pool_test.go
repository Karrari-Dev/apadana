package install

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestInstalledPoolWidensAFreshRequest(t *testing.T) {
	got, err := installedWireGuard(syntheticRequest().WireGuard)
	if err != nil || got.Pool.String() != "10.52.0.0/16" || got.ServerAddress.String() != "10.52.0.1" || got.Pool.Bits() != 16 {
		t.Fatalf("fresh pool: %v %s", err, got.Pool)
	}
	r, in, m := renderFixture(t)
	defer m.clear()
	files, err := renderFiles(r, in, m, 45001, 45001)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for i := range files {
			files[i].clear()
		}
	}()
	by := map[string][]byte{}
	for _, file := range files {
		by[file.path] = file.data
	}
	var node struct {
		Interfaces []struct {
			Pool          string `json:"pool"`
			ServerAddress string `json:"server_address"`
		} `json:"interfaces"`
	}
	if json.Unmarshal(by[configDirectory+"/local-node.json"], &node) != nil || len(node.Interfaces) != 1 || node.Interfaces[0].Pool != "10.52.0.0/16" || node.Interfaces[0].ServerAddress != "10.52.0.1" {
		t.Fatalf("local-node pool: %s", by[configDirectory+"/local-node.json"])
	}
	if !strings.Contains(string(by[configDirectory+"/network.json"]), `"pool":"10.52.0.0/16"`) {
		t.Fatalf("network pool: %s", by[configDirectory+"/network.json"])
	}
}

func TestInstalledPoolRejectsAReservedRange(t *testing.T) {
	spec := syntheticRequest().WireGuard
	spec.Pool = netip.MustParsePrefix("10.71.0.0/24")
	spec.ServerAddress = netip.MustParseAddr("10.71.0.1")
	if _, err := installedWireGuard(spec); err != ErrInvalid {
		t.Fatal(err)
	}
	spec.Pool = netip.MustParsePrefix("10.73.0.0/24")
	spec.ServerAddress = netip.MustParseAddr("10.73.0.1")
	if _, err := installedWireGuard(spec); err != ErrInvalid {
		t.Fatal(err)
	}
}

func TestInstalledPoolWidensTheFormerSharedBook(t *testing.T) {
	spec := syntheticRequest().WireGuard
	spec.Pool = netip.MustParsePrefix("10.66.20.0/24")
	spec.ServerAddress = netip.MustParseAddr("10.66.20.1")
	got, err := installedWireGuard(spec)
	if err != nil || got.Pool.String() != "10.66.0.0/16" || got.ServerAddress.String() != "10.66.20.1" {
		t.Fatalf("former shared book: %v %s", err, got.Pool)
	}
}

func TestInstalledPoolRejectsReservedAtRender(t *testing.T) {
	r, in, m := renderFixture(t)
	defer m.clear()
	r.WireGuard.Pool = netip.MustParsePrefix("10.77.31.0/24")
	r.WireGuard.ServerAddress = netip.MustParseAddr("10.77.31.1")
	if _, err := renderFiles(r, in, m, 45001, 45001); err != ErrInvalid {
		t.Fatal(err)
	}
}

func TestMaintenanceRegistrationKeepsTheStoredMask(t *testing.T) {
	spec := syntheticRequest().WireGuard
	kept, err := registeredWireGuard(spec, true)
	if err != nil || kept.Pool.String() != "10.52.0.0/24" {
		t.Fatalf("stored: %v %s", err, kept.Pool)
	}
	fresh, err := registeredWireGuard(spec, false)
	if err != nil || fresh.Pool.String() != "10.52.0.0/16" || fresh.ServerAddress != spec.ServerAddress {
		t.Fatalf("fresh: %v %s", err, fresh.Pool)
	}
}

func TestStoredInstallPoolStaysAtItsMask(t *testing.T) {
	got, err := validateRequest(syntheticRequest())
	if err != nil || got.WireGuard.Pool.Bits() != 24 || got.WireGuard.Pool.String() != "10.52.0.0/24" {
		t.Fatalf("stored request: %v %s", err, got.WireGuard.Pool)
	}
}
