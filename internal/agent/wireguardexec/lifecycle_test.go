package wireguardexec

import (
	"context"
	"errors"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
)

func TestOneCoordinatorPerStoreAndSafeReplacement(t *testing.T) {
	r := newRig(t)
	if other, err := New(node, r.store, r.resolver, r.native, r.authority, r.secrets); !errors.Is(err, journal.ErrCoordinatorOwned) || other != nil {
		t.Fatalf("second independent effect coordinator was allowed: %v", err)
	}
	if err := r.store.Close(); !errors.Is(err, journal.ErrCoordinatorOwned) {
		t.Fatalf("store released ownership while coordinator was live: %v", err)
	}
	if err := r.executor.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.executor.Apply(context.Background(), caller(), intent(t, 1, 1, 1, "ensure")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	other, err := New(node, r.store, r.resolver, r.native, r.authority, r.secrets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	if _, err := other.Apply(context.Background(), caller(), intent(t, 1, 1, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	if err := r.executor.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(node, r.store, r.resolver, r.native, r.authority, r.secrets); !errors.Is(err, journal.ErrCoordinatorOwned) {
		t.Fatal("old Close released a newer owner")
	}
}

func TestCloseDoesNotReleaseOwnershipUntilActiveEffectsFinish(t *testing.T) {
	r := newRig(t)
	entered := make(chan struct{})
	resume := make(chan struct{})
	r.native.beforeWrite = func() { close(entered); <-resume }
	done := make(chan error, 1)
	c := intent(t, 1, 1, 1, "ensure")
	go func() { _, err := r.executor.Apply(context.Background(), caller(), c); done <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("effect did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- r.executor.Close() }()
	if _, err := New(node, r.store, r.resolver, r.native, r.authority, r.secrets); !errors.Is(err, journal.ErrCoordinatorOwned) {
		t.Fatal("ownership released before active child finished")
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close stalled after effect")
	}
	if err := r.store.Close(); err != nil {
		t.Fatal(err)
	}
}
