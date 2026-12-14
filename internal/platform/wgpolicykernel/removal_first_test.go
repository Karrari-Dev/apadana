package wgpolicykernel

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
)

func TestKernelRemovalAllowsOnlyUnreconciledFirstUseNegativeBinding(t *testing.T) {
	for _, kind := range []string{"new-first", "exact-first", "changed-positive", "reset-positive", "changed-policy", "changed-address", "not-first-mode", "invalid-first"} {
		t.Run(kind, func(t *testing.T) {
			m := newAdmissionsModel(t, 1)
			m.expiry(t, "first_connection", 0, 0)
			target := m.targets[0]
			r := m.d.targets[2]
			target.FirstObservedUnix = 99
			want := kind == "new-first" || kind == "exact-first"
			switch kind {
			case "exact-first":
				r.First = 99
			case "changed-positive":
				r.First = 98
			case "reset-positive":
				r.First, target.FirstObservedUnix = 99, 0
			case "changed-policy":
				s := target.Policy.Spec()
				s.Revision++
				target.Policy, _ = wgpolicy.New(s)
			case "changed-address":
				target.AddressIPv4 = netip.MustParsePrefix("10.41.0.3/32")
			case "not-first-mode":
				s := target.Policy.Spec()
				s.ExpiryMode, s.FirstObservedDays = "none", 0
				target.Policy, _ = wgpolicy.New(s)
				r.Policy = target.Policy.Canonical()
			case "invalid-first":
				target.FirstObservedUnix = maxUnix
			}
			if sameRemovalTarget(r, target) != want {
				t.Fatal("negative binding admitted a reset/foreign policy or rejected final first-use")
			}
			if kind == "new-first" {

				e := m.d.Admit(context.Background(), target, ClockSample{100, 100}, admissionAllow)
				if !errors.Is(e, ErrConflict) || m.writes != 0 || m.saves != 0 {
					t.Fatal("negative first-use exception leaked into admission", e)
				}
			}
		})
	}
}
