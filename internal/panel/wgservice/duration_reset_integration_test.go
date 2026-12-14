package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
)

func TestManagedPGExplicitDurationResetVersusMetadata(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	input.Username = "DurationResetQA"
	days := int64(30)
	input.Policy.ExpiryType = "duration_days"
	input.Policy.ExpiryDays = &days
	original := f.create(t, input).Account
	read := func() (time.Time, int64) {
		t.Helper()
		var anchor time.Time
		var revision int64
		if err := f.pool.QueryRow(f.ctx, `SELECT duration_anchor,duration_reset_revision FROM wireguard_user_policy_intents WHERE user_id=$1`, original.ResourceID).Scan(&anchor, &revision); err != nil {
			t.Fatal(err)
		}
		return anchor, revision
	}
	initial, _ := read()
	note := "ordinary edit"
	edited := mutationChange(t, f, original, mutationOperation(976), ChangeInput{Note: users.Field[*string]{Present: true, Value: &note}}).Account
	metadata, rev := read()
	if !metadata.Equal(initial) || rev != 0 {
		t.Fatal("metadata unexpectedly renewed expiry")
	}
	updated := mutationChange(t, f, edited, mutationOperation(977), ChangeInput{
		resetDuration: true,
		Policy:        users.PolicyChange{ExpiryType: users.Field[string]{Present: true, Value: "duration_days"}, ExpiryDays: users.Field[*int64]{Present: true, Value: &days}},
	}).Account
	renewed, rev := read()
	if !renewed.After(initial) || !renewed.Equal(updated.UpdatedAt) || rev != updated.Revision {
		t.Fatal("explicit reset did not renew unchanged duration")
	}
}
