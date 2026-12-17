package users

import (
	"errors"
	"testing"
	"time"
)

func TestExpiryPatchIgnoresOmittedFieldsFromThePreviousMode(t *testing.T) {
	intent := userIntent()
	days := int64(7)
	intent.Policy.ExpiryType, intent.Policy.ExpiryDays = "duration_days", &days
	date := time.Date(2026, 12, 18, 12, 30, 0, 0, time.UTC)
	fixed := PolicyChange{ExpiryType: Field[string]{Present: true, Value: "fixed"}, ExpiryAt: Field[*time.Time]{Present: true, Value: &date}}
	got, err := applyChange(Account{Intent: intent}, Change{Policy: fixed})
	if err != nil || got.Policy.ExpiryDays != nil || got.Policy.ExpiryAt == nil || !got.Policy.ExpiryAt.Equal(date) {
		t.Fatalf("fixed expiry retained obsolete days: %v", err)
	}
	none := PolicyChange{ExpiryType: Field[string]{Present: true, Value: "none"}}
	got, err = applyChange(Account{Intent: got}, Change{Policy: none})
	if err != nil || got.Policy.ExpiryAt != nil || got.Policy.ExpiryDays != nil {
		t.Fatalf("none retained a previous expiration: %v", err)
	}
	fixed.ExpiryDays = Field[*int64]{Present: true, Value: &days}
	if _, err = applyChange(Account{Intent: intent}, Change{Policy: fixed}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("explicit incompatible fields were accepted: %v", err)
	}
}

func TestWireGuardDeviceCountFollowsMaxConnections(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		mode string
		cap  *int64
		want int64
	}{{"strict", nil, 1}, {"strict", n(1), 1}, {"strict", n(2), 2}, {"soft", n(3), 3}, {"strict", n(10), 10}, {"strict", n(11), 10}, {"strict", n(500), 10}, {"unlimited", n(4), 1}, {"unlimited", nil, 1}} {
		if got := WireGuardDeviceCount(Policy{ConnectionMode: tc.mode, MaxConnections: tc.cap}); got != tc.want {
			t.Fatalf("mode %s cap %v: %d devices, want %d", tc.mode, tc.cap, got, tc.want)
		}
	}
}

func TestCanonicalIntentDerivesTheDeviceCount(t *testing.T) {
	two := int64(2)
	intent := userIntent()
	intent.Policy.MaxConnections = &two
	intent.Policy.WireGuardDevices = 9
	_, effective, err := canonicalIntent(intent)
	if err != nil {
		t.Fatal(err)
	}
	if effective.Policy.WireGuardDevices != 2 {
		t.Fatalf("stored %d devices, want 2 from max_connections", effective.Policy.WireGuardDevices)
	}
}

func TestAChangeToMaxConnectionsChangesTheDeviceCount(t *testing.T) {
	one, three := int64(1), int64(3)
	intent := userIntent()
	intent.Policy.MaxConnections = &one
	op := "d0d0d0d0-d0d0-40d0-80d0-d0d0d0d0d0d0"
	change, err := canonicalChange(Change{OperationID: op, Policy: PolicyChange{MaxConnections: Field[*int64]{Present: true, Value: &three}}})
	if err != nil {
		t.Fatal(err)
	}
	after, err := applyChange(Account{Intent: intent}, change)
	if err != nil {
		t.Fatal(err)
	}
	if after.Policy.WireGuardDevices != 3 {
		t.Fatalf("after the change %d devices, want 3", after.Policy.WireGuardDevices)
	}
	change, err = canonicalChange(Change{OperationID: op, Policy: PolicyChange{MaxConnections: Field[*int64]{Present: true, Value: nil}}})
	if err != nil {
		t.Fatal(err)
	}
	if after, err = applyChange(Account{Intent: after}, change); err != nil || after.Policy.WireGuardDevices != 1 {
		t.Fatalf("removing the cap left %d devices (%v), want 1", after.Policy.WireGuardDevices, err)
	}
}

func TestStoredDeviceCountStaysBounded(t *testing.T) {
	base := Policy{ConnectionMode: "strict", ExpiryType: "none", WireGuardDevices: 1}
	if !validPolicy(base) {
		t.Fatal("control: a one-device policy is invalid")
	}
	for _, n := range []int64{0, 11} {
		base.WireGuardDevices = n
		if validPolicy(base) {
			t.Fatalf("a stored policy with %d devices is valid", n)
		}
	}
}

func TestCanonicalIntentEnforcesConnectionCapWithoutChangingUnlimited(t *testing.T) {
	for _, limit := range []int64{9, 10, 11} {
		intent := userIntent()
		intent.Policy.MaxConnections = &limit
		_, effective, err := canonicalIntent(intent)
		if limit == 11 {
			if err == nil {
				t.Fatal("an above-maximum cap was accepted on create")
			}
			continue
		}
		if err != nil || effective.Policy.MaxConnections == nil || *effective.Policy.MaxConnections != limit {
			t.Fatalf("valid cap %d was not retained: %v", limit, err)
		}
	}
	intent := userIntent()
	intent.Policy.ConnectionMode = "unlimited"
	intent.Policy.MaxConnections = nil
	_, effective, err := canonicalIntent(intent)
	if err != nil || effective.Policy.MaxConnections != nil || effective.Policy.WireGuardDevices != 1 {
		t.Fatal("unlimited semantics changed", err)
	}
}
