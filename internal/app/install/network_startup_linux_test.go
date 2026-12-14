//go:build linux

package install

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestInstallNativeAddressValidationDownThenUp(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("APADANA_INSTALL_NATIVE_FIXTURE_NETNS") != "1" {
		t.Skip("NOT_RUN: requires explicit isolated root network fixture")
	}
	self, e := os.Readlink("/proc/self/ns/net")
	initial, ie := os.Readlink("/proc/1/ns/net")
	if e != nil || ie != nil || self == initial {
		t.Fatal("isolated network namespace not established")
	}
	interfaces, e := net.Interfaces()
	if e != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("fresh loopback-only namespace required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if e = runDiscard(ctx, toolIP, "link", "add", "name", interfaceNameOwned, "type", "wireguard"); e != nil {
		t.Fatal("synthetic WireGuard interface creation failed")
	}
	link, exists, e := findOwnedLink(ctx)
	if e != nil || !exists || link.IfIndex < 1 || linkUp(link) {
		t.Fatal("created down interface identity unavailable")
	}
	index := link.IfIndex
	const alias = "apadana-install-route-fixture"
	if e = runDiscard(ctx, toolIP, "link", "set", "dev", interfaceNameOwned, "alias", alias); e != nil {
		t.Fatal("synthetic interface alias unavailable")
	}
	t.Cleanup(func() {
		actual, er := os.Readlink("/proc/self/ns/net")
		if er != nil || actual != self {
			t.Error("fixture namespace changed; preserve interface")
			return
		}
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		v, ok, er := findOwnedLink(cleanup)
		if er != nil || !ok || v.IfIndex != index || v.IfAlias != alias || v.LinkInfo.Kind != "wireguard" {
			t.Error("fixture interface identity changed; preserve interface")
			return
		}
		if runDiscard(cleanup, toolIP, "link", "delete", "dev", interfaceNameOwned) != nil {
			t.Error("synthetic interface cleanup failed")
		}
	})
	s := WireGuardSpec{Pool: netip.MustParsePrefix("10.52.0.0/24"), ServerAddress: netip.MustParseAddr("10.52.0.1")}
	if e = runDiscard(ctx, toolIP, "address", "add", "10.52.0.1/24", "dev", interfaceNameOwned); e != nil {
		t.Fatal("synthetic address assignment failed")
	}

	if e = verifyAssignedAddress(ctx, s, false); e != nil {
		t.Fatal("valid assigned address rejected before link up")
	}
	if e = verifyAddress(ctx, s); !errors.Is(e, ErrDrift) {
		t.Fatal("strict ready-state check accepted a missing connected route")
	}
	if e = runDiscard(ctx, toolIP, "link", "set", "dev", interfaceNameOwned, "up"); e != nil {
		t.Fatal("synthetic link up failed")
	}
	if e = verifyAddress(ctx, s); e != nil {
		t.Fatal("actual connected route rejected after link up")
	}

	if e = runDiscard(ctx, toolIP, "route", "delete", "10.52.0.0/24", "dev", interfaceNameOwned); e != nil {
		t.Fatal("synthetic connected-route removal failed")
	}
	if e = verifyAddress(ctx, s); !errors.Is(e, ErrDrift) {
		t.Fatal("strict post-up validation accepted a removed route")
	}
}

func TestInstallPreUpRouteValidationRejectsForeignOverlap(t *testing.T) {
	s := WireGuardSpec{Pool: netip.MustParsePrefix("10.52.0.0/24"), ServerAddress: netip.MustParseAddr("10.52.0.1")}
	raw := []byte(`[{"dst":"10.52.0.0/24","dev":"foreign0","protocol":"kernel","scope":"link","prefsrc":"10.52.0.1"}]`)
	if e := validateRoutes(raw, s, true, false); !errors.Is(e, ErrConflict) {
		t.Fatal("pre-up validation accepted a foreign overlapping route")
	}
}
