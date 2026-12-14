package wireguardexec

import (
	"context"
	"errors"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
)

func TestReconcileKeepsTheWatchdogObservationUnlessPolicyFails(t *testing.T) {
	if !keepsObservation(nil) || !keepsObservation(ErrBusy) || !keepsObservation(errors.Join(ErrBusy, context.DeadlineExceeded)) {
		t.Fatal("a busy or successful reconcile dropped the watchdog observation")
	}
	if keepsObservation(ErrStorage) || keepsObservation(ErrDenied) || keepsObservation(journal.ErrConflict) {
		t.Fatal("a failed policy read kept the watchdog observation")
	}
}

func TestFailedPolicyReadDropsTheWatchdogObservation(t *testing.T) {
	r := newRig(t)
	iface := r.resolver.value
	i := &policyInterface{owned: iface}
	before := &policyFresh{observed: time.Now()}
	i.fresh.Store(before)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &policyRuntime{authority: &LocalAuthority{&localAuthorityState{nodeID: node}}, journal: r.store, interfaces: map[string]*policyInterface{iface.ID: i}}
	if err := p.reconcile(ctx, iface, time.Now()); err == nil || i.fresh.Load() != nil {
		t.Fatal("a failed policy read kept the watchdog open")
	}
}
