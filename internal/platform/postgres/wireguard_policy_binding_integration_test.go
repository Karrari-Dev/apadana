package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWGPolicyBindingValidation(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	if _, e := s.PolicyBindingTx(context.Background(), forbiddenSecretTx{}, "", ""); !errors.Is(e, ErrWGInvalid) {
		t.Fatal("invalid identity reached SQL")
	}
}
func TestWGPolicyBindingOriginalBaselineAfterProgressAndPolicy(t *testing.T) {
	f := cancelPGSetup(t)
	wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	original := f.intent.CommandID
	policyUpgrade(t, f, cancelOperation(9950), policyTemplate())
	var b WGPolicyBinding
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var e error
		b, e = f.store.PolicyBindingTx(f.ctx, tx, testNode, f.intent.ResourceID)
		return e
	})
	if e != nil || b.UserID != cancelUserResource || b.Lifetime != original || b.Generation != 1 || b.Revision != 1 || b.MeterEpoch != policyEpoch {
		t.Fatal("policy update replaced original generation lineage", e)
	}
}
