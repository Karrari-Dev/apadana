package wgservice

import "testing"

func TestManagedPGBulkAcceptedAdditiveOperationResumesWithoutAddingTwice(t *testing.T) {
	f := managedPG(t)
	original := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	add := int64(4000000000)
	job := bulkStored{Owner: original.OwnerID, Hash: f.token, Action: "add_data_limit_gb", Volume: &add, VolumeSet: true, Inflight: &original.ID, InflightOp: mutationOperation(5921)}
	if _, _, err := f.service.applyBulkAttempt(f.ctx, job, original.ID); err != nil {
		t.Fatal(err)
	}
	first, err := f.service.Get(f.ctx, f.token, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.service.applyBulkAttempt(f.ctx, job, original.ID); err != nil {
		t.Fatalf("already accepted operation must settle after a skipped checkpoint: %v", err)
	}
	got, err := f.service.Get(f.ctx, f.token, original.ID)
	want := *original.Policy.VolumeBytes + add
	if err != nil || got.Revision != first.Revision || got.Policy.VolumeBytes == nil || *got.Policy.VolumeBytes != want {
		t.Fatalf("resumed operation changed the result: %v", err)
	}
}
