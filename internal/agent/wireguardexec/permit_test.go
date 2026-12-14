package wireguardexec

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestPermitCheckCannotOutliveCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &Permit{nodeID: node, digest: sha256.Sum256([]byte("synthetic command")), expires: time.Now().Add(time.Minute), check: func(context.Context) error {
		cancel()
		return nil
	}}
	if err := p.valid(ctx, node, p.digest); !errors.Is(err, context.Canceled) {
		t.Fatalf("policy check returning nil erased cancellation: %v", err)
	}
}

func TestPermitCheckCannotOutliveExpiry(t *testing.T) {
	p := &Permit{nodeID: node, digest: sha256.Sum256([]byte("synthetic command")), expires: time.Now().Add(time.Millisecond)}
	p.check = func(context.Context) error {

		<-time.After(3 * time.Millisecond)
		return nil
	}
	if err := p.valid(context.Background(), node, p.digest); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired permit survived slow policy check: %v", err)
	}
}

func TestRevocationInsideNativePreparationPreventsSet(t *testing.T) {
	r := newRig(t)
	var revoked atomic.Bool
	r.authority.checkHook = func() error {
		if revoked.Load() {
			return ErrDenied
		}
		return nil
	}
	r.native.beforeWrite = func() { revoked.Store(true) }
	c := intent(t, 1, 1, 1, "ensure")
	receipt, err := r.executor.Apply(context.Background(), caller(), c)
	if !errors.Is(err, ErrDenied) || receipt.CommandID != "" || r.native.ensures != 0 {
		t.Fatalf("revoked operation crossed mutation boundary: %v", err)
	}
	view, err := r.store.LookupPeer(context.Background(), c, identity(node, r.resolver.value))
	if err != nil || view.Reservation == nil || !view.Reservation.NeedsReconcile || view.Reservation.Receipt != nil {
		t.Fatalf("denied native effect must remain recoverable pending: %v", err)
	}
}
