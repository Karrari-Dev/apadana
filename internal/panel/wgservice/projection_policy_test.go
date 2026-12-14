package wgservice

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func projectionPtr[T any](v T) *T { return &v }

func policyProjectionFixture() policyProjectionRow {
	return policyProjectionRow{revision: projectionPtr(int64(4)), mode: projectionPtr("first_connection"), days: projectionPtr(int64(2)), deadline: projectionPtr(int64(0)), epoch: projectionPtr("11111111-2222-4333-8444-555555555555"), first: projectionPtr(int64(0)), matches: true}
}

func TestWGPolicyProjectionCommittedDeadlineAndNoImplicitClock(t *testing.T) {
	for _, mode := range []string{"unlimited", "fixed", "duration", "waiting-zero", "waiting-unregistered", "observed"} {
		t.Run(mode, func(t *testing.T) {
			r := policyProjectionFixture()
			wantState := "resolved"
			var want int64
			switch mode {
			case "unlimited":
				r.mode = projectionPtr("none")
				r.days = nil
				wantState = "unlimited"
			case "fixed":
				r.mode = projectionPtr("fixed")
				r.days = nil
				v := time.Unix(1794300000, 123456000).UTC()
				r.at = &v
				r.deadline = projectionPtr(v.Unix())
				want = v.Unix()
			case "duration":
				r.mode = projectionPtr("duration_days")
				v := time.Unix(1700000000, 0).UTC()
				r.anchor = &v
				r.deadline = projectionPtr(v.Unix() + 2*86400)
				want = *r.deadline
			case "waiting-zero":
				wantState = "waiting_first_use"
			case "waiting-unregistered":
				r.epoch = nil
				r.first = nil
				wantState = "waiting_first_use"
			case "observed":
				r.first = projectionPtr(int64(1794300000))
				want = *r.first + 2*86400
			}
			p := projectWireGuardPolicy(4, false, r)
			if p == nil || p.State != wantState || p.ExpiryMode != *r.mode {
				t.Fatal("committed policy shape lost")
			}
			if want == 0 && p.EffectiveExpiresAt != nil || want > 0 && (p.EffectiveExpiresAt == nil || p.EffectiveExpiresAt.Unix() != want || p.EffectiveExpiresAt.Location() != time.UTC) {
				t.Fatal("deadline guessed or changed from durable evidence")
			}
			if mode == "observed" {
				if p.FirstObservedAt == nil || p.FirstObservedAt.Unix() != *r.first {
					t.Fatal("genuine first observation lost")
				}
			} else if p.FirstObservedAt != nil {
				t.Fatal("zero first observation became a timestamp")
			}
		})
	}
}

func TestWGPolicyProjectionRejectsUnprovenState(t *testing.T) {
	for name, mutate := range map[string]func(*policyProjectionRow){
		"no-desired":                   func(r *policyProjectionRow) { r.revision = nil },
		"stale-revision":               func(r *policyProjectionRow) { r.revision = projectionPtr(int64(3)) },
		"mismatched-desired-fields":    func(r *policyProjectionRow) { r.matches = false },
		"invalid-epoch":                func(r *policyProjectionRow) { r.epoch = projectionPtr("not-an-epoch") },
		"missing-first":                func(r *policyProjectionRow) { r.first = nil },
		"missing-epoch-positive-first": func(r *policyProjectionRow) { r.epoch = nil; r.first = projectionPtr(int64(9)) },
		"overflow":                     func(r *policyProjectionRow) { r.first = projectionPtr(int64(253402300799)) },
		"negative-first":               func(r *policyProjectionRow) { r.first = projectionPtr(int64(-1)) },
		"unexpected-first-deadline":    func(r *policyProjectionRow) { r.deadline = projectionPtr(int64(100)) },
		"unknown-mode":                 func(r *policyProjectionRow) { r.mode = projectionPtr("new-unproven-mode") },
	} {
		t.Run(name, func(t *testing.T) {
			r := policyProjectionFixture()
			mutate(&r)
			if projectWireGuardPolicy(4, false, r) != nil {
				t.Fatal("inconsistent evidence became public expiry")
			}
		})
	}
	r := policyProjectionFixture()
	if projectWireGuardPolicy(4, true, r) != nil {
		t.Fatal("deleted desired state advertised active policy evidence")
	}
}

func TestWGPolicyProjectionRevisionFenceAndDetachedTimes(t *testing.T) {
	r := policyProjectionFixture()
	r.first = projectionPtr(int64(1794300000))
	v := UserProjection{AccountRevision: 4, Policy: projectWireGuardPolicy(4, false, r)}
	if v.PolicyForRevision(3) != nil || v.PolicyForRevision(0) != nil {
		t.Fatal("fresh expiry mixed with stale account DTO")
	}
	got := v.PolicyForRevision(4)
	if got == nil {
		t.Fatal("same revision projection disappeared")
	}
	*got.FirstObservedAt = time.Unix(1, 0)
	*got.EffectiveExpiresAt = time.Unix(2, 0)
	if v.Policy.FirstObservedAt.Unix() != 1794300000 || v.Policy.EffectiveExpiresAt.Unix() != 1794300000+2*86400 {
		t.Fatal("DTO mutation changed projection evidence")
	}
}

func TestWGPolicyProjectionPublicJSONContainsNoEpochOrClaims(t *testing.T) {
	r := policyProjectionFixture()
	raw, e := json.Marshal(projectWireGuardPolicy(4, false, r))
	if e != nil {
		t.Fatal("public policy encoding failed")
	}
	var got map[string]any
	if json.Unmarshal(raw, &got) != nil || len(got) != 4 || got["state"] != "waiting_first_use" || got["first_observed_at"] != nil || got["effective_expires_at"] != nil {
		t.Fatal("policy JSON lost explicit unknown timestamps")
	}
	for _, bad := range []string{*r.epoch, "meter_epoch", "online", "native", "applied"} {
		if strings.Contains(string(raw), bad) {
			t.Fatal("public policy leaked internal identity or fabricated native status")
		}
	}
}
