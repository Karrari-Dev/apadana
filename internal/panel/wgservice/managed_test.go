package wgservice

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
)

func TestManagedPolicyTemplateDeadline(t *testing.T) {
	day := int64(2)
	speed := int64(1200)
	a := users.Account{Intent: users.Intent{Policy: users.Policy{WireGuardEnabled: true, ConnectionMode: "strict", ExpiryType: "duration_days", ExpiryDays: &day}}, CreatedAt: time.Unix(1000, 0), UpdatedAt: time.Unix(2000, 0)}
	t.Run("create", func(t *testing.T) {
		p, e := managedTemplate(a, nil)
		if e != nil || p.DeadlineUnix != 1000+2*86400 {
			t.Fatal("deadline must use persisted create timestamp")
		}
	})
	t.Run("quota-update-preserves", func(t *testing.T) {
		old := a
		a.Policy.SpeedKbps = &speed
		p, e := managedTemplate(a, &old)
		if e != nil || p.DeadlineUnix != 1000+2*86400 {
			t.Fatal("unrelated edit extended duration")
		}
	})
	t.Run("explicit-expiry-change", func(t *testing.T) {
		old := a
		three := int64(3)
		a.Policy.ExpiryDays = &three
		p, e := managedTemplate(a, &old)
		if e != nil || p.DeadlineUnix != 2000+3*86400 {
			t.Fatal("explicit expiry must use accepted update timestamp")
		}
	})
}

func TestManagedPolicySupportBoundaries(t *testing.T) {
	p := users.Policy{WireGuardEnabled: true, ConnectionMode: "strict", ExpiryType: "none"}
	n := int64(100)
	p.SpeedKbps = &n
	if (&Service{}).rejectPolicy(p, false) {
		t.Fatal("trusted opt-in rejected supported metadata")
	}
	p.OpenVPNEnabled = true
	if (&Service{}).rejectPolicy(p, false) {
		t.Fatal("the OpenVPN switch was rejected")
	}
	p.AnyConnectEnabled = true
	if (&Service{}).rejectPolicy(p, false) {
		t.Fatal("the AnyConnect switch was rejected")
	}
	p.L2TPEnabled = true
	if (&Service{}).rejectPolicy(p, false) {
		t.Fatal("the L2TP switch was rejected")
	}
	p.L2TPEnabled = false
	p.OpenVPNEnabled = false
	ciscoOnly := users.Policy{AnyConnectEnabled: true, ConnectionMode: "strict", ExpiryType: "none"}
	if (&Service{}).rejectPolicy(ciscoOnly, false) {
		t.Fatal("an AnyConnect-only account was rejected")
	}
	l2tpOnly := users.Policy{L2TPEnabled: true, ConnectionMode: "strict", ExpiryType: "none"}
	if (&Service{}).rejectPolicy(l2tpOnly, false) {
		t.Fatal("an L2TP-only account was rejected")
	}
	openVPNOnly := users.Policy{OpenVPNEnabled: true, ConnectionMode: "strict", ExpiryType: "none"}
	if (&Service{}).rejectPolicy(openVPNOnly, false) {
		t.Fatal("an OpenVPN-only account was rejected")
	}
	if !(&Service{}).rejectPolicy(users.Policy{ConnectionMode: "strict", ExpiryType: "none"}, false) {
		t.Fatal("an account with no protocol was accepted")
	}
	cap := int64(2)
	p.MaxConnections = &cap
	if (&Service{}).rejectPolicy(p, true) {
		t.Fatal("a connection cap within the stored ceiling was rejected")
	}
	tooMany := int64(9)
	p.MaxConnections = &tooMany
	if (&Service{}).rejectPolicy(p, true) {
		t.Fatal("a connection cap above 8 was rejected")
	}
	p.MaxConnections = nil
	p.WireGuardEnabled = false
	if (&Service{}).rejectPolicy(p, true) {
		t.Fatal("disabled desired intent should remain editable")
	}
	p.AnyConnectEnabled = false
	if !(&Service{}).rejectPolicy(p, true) {
		t.Fatal("an account with no protocol stayed editable")
	}
}

func TestProfileSlotsKeepsTheLowestAddress(t *testing.T) {
	peers := []postgres.WGPlacement{
		{ResourceID: "bbbbbbbb-bbbb-4bbb-8bbb-000000000003", State: "active", AddressIPv4: netip.MustParsePrefix("10.77.0.4/32")},
		{ResourceID: "bbbbbbbb-bbbb-4bbb-8bbb-000000000002", State: "active", AddressIPv4: netip.MustParsePrefix("10.77.0.2/32")},
		{ResourceID: "bbbbbbbb-bbbb-4bbb-8bbb-000000000004", State: "active", AddressIPv4: netip.MustParsePrefix("10.77.0.5/32")},
	}
	wide, err := profileSlots("node", nil, 9)
	if err != nil || len(wide) != 9 {
		t.Fatal("a profile count above 8 was rejected", err, len(wide))
	}
	kept, err := profileSlots("node", peers, 1)
	if err != nil || len(kept) != 3 || kept[0].drop || kept[0].peer.ResourceID != peers[1].ResourceID || !kept[1].drop || !kept[2].drop {
		t.Fatal("lowering the count did not keep the first profile")
	}
	added, err := profileSlots("node", peers[:1], 3)
	if err != nil || len(added) != 3 || added[0].peer == nil || added[1].peer != nil || added[2].peer != nil {
		t.Fatal("raising the count did not add the missing profiles")
	}
	for _, state := range []string{"disabled", "cancelled_disabled", "epoch_disabled"} {
		settled := append([]postgres.WGPlacement(nil), peers[:1]...)
		settled[0].State = state
		slots, err := profileSlots("node", settled, 2)
		if err != nil || len(slots) != 2 || slots[0].peer == nil || slots[0].drop || slots[1].peer != nil {
			t.Fatalf("settled state %s was not allowed during profile slot adjustment: err=%v len=%d", state, err, len(slots))
		}
	}
	for _, state := range []string{"pending", "disabling", "removing", "rekey_removing"} {
		inFlight := append([]postgres.WGPlacement(nil), peers[:1]...)
		inFlight[0].State = state
		if _, err = profileSlots("node", inFlight, 2); !errors.Is(err, ErrConflict) {
			t.Fatalf("in-flight state %s did not return ErrConflict: %v", state, err)
		}
	}
}

func TestManagedPolicyMetadataAndFixedPrecision(t *testing.T) {
	p := users.Policy{WireGuardEnabled: true, ExpiryType: "none", ConnectionMode: "strict"}
	q := p
	q.ConnectionMode = "unlimited"
	if !sameEnforcement(p, q) {
		t.Fatal("unbounded connection mode metadata caused native ensure")
	}
	q.OpenVPNEnabled = true
	if !sameEnforcement(p, q) {
		t.Fatal("the OpenVPN switch changed the WireGuard policy")
	}
	q.AnyConnectEnabled = true
	if !sameEnforcement(p, q) {
		t.Fatal("the AnyConnect switch changed the WireGuard policy")
	}
	q.L2TPEnabled = true
	if !sameEnforcement(p, q) {
		t.Fatal("the L2TP switch changed the WireGuard policy")
	}
	at := time.Unix(1000, 999999900)
	a := users.Account{Intent: users.Intent{Policy: users.Policy{ExpiryType: "fixed", ExpiryAt: &at}}}
	v, e := managedTemplate(a, nil)
	if e != nil || v.DeadlineUnix != 1001 {
		t.Fatal("fixed deadline differs from durable PG timestamp precision")
	}
}
