package wgservice

import (
	"testing"
	"time"
)

func TestManagedPGBulkExtendDoesNotShortenDuration(t *testing.T) {
	f := managedPG(t)
	input := wgServicePGInput()
	input.Username = "DurationExtendQA"
	days := int64(20)
	input.Policy.ExpiryType = "duration_days"
	input.Policy.ExpiryDays = &days
	a := f.create(t, input).Account
	var original int64
	if err := f.pool.QueryRow(f.ctx, "SELECT deadline_unix FROM wireguard_user_policy_intents WHERE user_id=$1", a.ResourceID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	extra := 5
	if _, _, err := f.service.applyBulkAttempt(f.ctx, bulkStored{Owner: a.OwnerID, Hash: f.token, Action: "extend_expiry_days", Days: &extra}, a.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.service.Get(f.ctx, f.token, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Unix(original, 0).UTC().Add(5 * 24 * time.Hour)
	if got.Policy.ExpiryAt == nil || !got.Policy.ExpiryAt.Equal(want) {
		t.Fatalf("extension must add five days to the existing effective deadline, got %v want %v", got.Policy.ExpiryAt, want)
	}
}

func TestBulkExpiryDoesNotEnableAccountWithUnknownTraffic(t *testing.T) {
	limit := int64(1000)
	now := time.Unix(1700000000, 0).UTC()
	for _, action := range []string{"extend_expiry_days", "set_expiry_days"} {
		plan, err := planBulk(bulkSubject{Name: "sample", Volume: &limit}, action, 2, 0, false, now)
		if err != nil || !plan.TouchExpiry || plan.ActiveSet || plan.Warning == "" {
			t.Fatalf("%s with unknown traffic must update expiry without reactivating: %+v %v", action, plan, err)
		}
	}
}

func TestManagedPGBulkExtendKeepsUnlimitedAndWaitingAccounts(t *testing.T) {
	for _, mode := range []string{"none", "first_connection"} {
		t.Run(mode, func(t *testing.T) {
			f := managedPG(t)
			in := wgServicePGInput()
			in.Username = "BulkExpiryPolicyQA"
			in.Active = false
			in.Policy.ExpiryType = mode
			if mode == "first_connection" {
				days := int64(20)
				in.Policy.ExpiryDays = &days
			}
			original := f.create(t, in).Account
			extra := 5
			job := bulkStored{Owner: original.OwnerID, Hash: f.token, Action: "extend_expiry_days", Days: &extra}
			if _, _, err := f.service.applyBulkAttempt(f.ctx, job, original.ID); err != nil {
				t.Fatal(err)
			}
			got, err := f.service.Get(f.ctx, f.token, original.ID)
			if err != nil || got.Policy.ExpiryType != mode || got.Active || got.Policy.ExpiryAt != nil {
				t.Fatalf("extension must preserve mode and inactive state: %v", err)
			}
			if mode == "none" {
				if got.Revision != original.Revision || got.Policy.ExpiryDays != nil {
					t.Fatal("unlimited account changed")
				}
			} else {
				if got.Policy.ExpiryDays == nil || *got.Policy.ExpiryDays != 25 {
					t.Fatal("waiting duration did not increase to 25")
				}
				v, err := f.service.ProjectUsers(f.ctx, f.token, []int64{got.ID})
				policy := v[got.ID].PolicyForRevision(got.Revision)
				if err != nil || policy == nil || policy.State != "waiting_first_use" || policy.EffectiveExpiresAt != nil {
					t.Fatalf("the clock started before first use: %v", err)
				}
			}
		})
	}
}
