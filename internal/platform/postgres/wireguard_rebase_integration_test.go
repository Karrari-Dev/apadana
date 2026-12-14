package postgres

import (
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"github.com/jackc/pgx/v5"
)

func rebaseOnce(t *testing.T, f *cancelPGFixture, id, nodeCommand string, nodeRevision, nodePolicy int64, speed int64) (WGPlacement, bool) {
	t.Helper()
	var out WGPlacement
	var done bool
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		build := func(b WGPolicyBinding) (wgpolicy.Snapshot, error) {
			template := policyTemplate()
			template.SpeedKbps = &speed
			return f.store.BuildPolicyTx(f.ctx, tx, b, template)
		}
		var e error
		out, done, e = f.store.RebasePolicyTx(f.ctx, tx, id, testNode, f.intent.ResourceID, nodeCommand, 1, nodeRevision, nodePolicy, build)
		return e
	})
	if e != nil {
		t.Fatal("rebase failed", e)
	}
	return out, done
}

func TestWGPolicyRebaseAboveNodeHighwaterAfterRestore(t *testing.T) {
	f := cancelPGSetup(t)
	initial := wgClaimOne(t, f.pool, f.ctx, testNode)
	_ = wgComplete(t, f.store, f.pool, f.ctx, initial)
	template := policyTemplate()
	limited := int64(2048)
	template.SpeedKbps = &limited
	_, _ = policyUpgrade(t, f, cancelOperation(9810), template)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	if current := wgComplete(t, f.store, f.pool, f.ctx, d); current.State != "active" || current.Revision != 2 {
		t.Fatal("restored head is not active at revision 2")
	}
	if _, done := rebaseOnce(t, f, cancelOperation(9811), d.ID, 2, 1, 2048); done {
		t.Fatal("a node on the same command was rebased")
	}
	if _, done := rebaseOnce(t, f, cancelOperation(9812), cancelOperation(9899), 1, 1, 2048); done {
		t.Fatal("a node behind the panel was rebased")
	}
	out, done := rebaseOnce(t, f, cancelOperation(9813), cancelOperation(9898), 5, 3, 2048)
	if !done || out.Revision != 6 || out.State != "pending" || out.Policy.Spec().Revision != 4 || out.Policy.Spec().SpeedKbps == nil || *out.Policy.Spec().SpeedKbps != 2048 {
		t.Fatal("rebase did not jump above the node highwater with the restored speed")
	}
	next := wgClaimOne(t, f.pool, f.ctx, testNode)
	if next.Revision != 6 || next.Generation != 1 || next.Operation != "ensure" {
		t.Fatalf("rebased command revision %d", next.Revision)
	}
	if current := wgComplete(t, f.store, f.pool, f.ctx, next); current.State != "active" || current.Revision != 6 {
		t.Fatal("rebased command did not complete")
	}
	if state := policyRead(t, f); state.CommandID != next.ID || state.Snapshot.Spec().Revision != 4 {
		t.Fatal("policy head is not the rebased command")
	}
	conflict, done := rebaseOnce(t, f, cancelOperation(9814), cancelOperation(9897), 6, 4, 2048)
	if !done || conflict.Revision != 7 || conflict.Policy.Spec().Revision != 5 {
		t.Fatal("conflict at the same revision was not moved above the node")
	}
	again := wgClaimOne(t, f.pool, f.ctx, testNode)
	if current := wgComplete(t, f.store, f.pool, f.ctx, again); current.Revision != 7 {
		t.Fatal("conflict rebase did not complete")
	}
	if _, done := rebaseOnce(t, f, cancelOperation(9815), again.ID, 7, 5, 2048); done {
		t.Fatal("an in-sync node was rebased again")
	}
}
