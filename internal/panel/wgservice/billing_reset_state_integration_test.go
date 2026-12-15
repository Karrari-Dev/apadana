package wgservice

import (
	"context"
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
)

func TestManagedPGResetDoesNotOverrideNewerManualDisable(t *testing.T) {
	f := managedPG(t)
	original := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	initial := mutationChange(t, f, original, mutationOperation(5910), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	f.complete(t, wgServicePGNodeOne)
	var updated int64
	f.service.SetUsagePeriodOpener(func(ctx context.Context, resource, period string) ([]postgres.BillingFence, error) {
		note := "keep account disabled after edit"
		result := mutationChange(t, f, initial, mutationOperation(5911), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}, Note: users.Field[*string]{Present: true, Value: &note}})
		updated = result.Account.Revision
		return nil, nil
	})
	r, err := f.service.ResetUsage(f.ctx, f.token, mutationOperation(5912), initial.ID, initial.Revision, true)
	if err != nil {
		t.Fatal(err)
	}
	if updated <= initial.Revision {
		t.Fatal("fixture did not update account during reset")
	}
	if r.Account.Active || r.Account.Revision != updated {
		t.Fatalf("reset overrode the newer account state: active=%v rev=%d want %d", r.Account.Active, r.Account.Revision, updated)
	}
}
