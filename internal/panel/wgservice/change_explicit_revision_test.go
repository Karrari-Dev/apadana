package wgservice

import (
	"errors"
	"testing"

	"apadana.local/apadana/internal/panel/users"
)

func TestManagedPGExplicitRevisionRejectsFreshStaleEditAndReplaysOriginal(t *testing.T) {
	f := managedPG(t)
	original := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	note := "first editor"
	first := ChangeInput{Note: users.Field[*string]{Present: true, Value: &note}}
	one, err := f.service.ChangeIfCurrent(f.ctx, f.token, mutationOperation(5780), original.ID, original.Revision, first)
	if err != nil {
		t.Fatal(err)
	}
	other := "stale editor"
	if _, err = f.service.ChangeIfCurrent(f.ctx, f.token, mutationOperation(5781), original.ID, original.Revision, ChangeInput{Note: users.Field[*string]{Present: true, Value: &other}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale edit should conflict, got %v", err)
	}
	current, err := f.service.Get(f.ctx, f.token, original.ID)
	if err != nil || current.Revision != one.Account.Revision || current.Note == nil || *current.Note != note {
		t.Fatalf("the accepted edit changed: %v", err)
	}
	replay, err := f.service.ChangeIfCurrent(f.ctx, f.token, mutationOperation(5780), original.ID, original.Revision, first)
	if err != nil || !replay.Replay || replay.Account.Revision != one.Account.Revision {
		t.Fatalf("accepted edit did not replay: %v", err)
	}
}
