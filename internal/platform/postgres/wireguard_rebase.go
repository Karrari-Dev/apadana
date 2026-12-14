package postgres

import (
	"context"
	"math"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"github.com/jackc/pgx/v5"
)

func RebaseTarget(panelGeneration, panelRevision, panelPolicy, nodeGeneration, nodeRevision, nodePolicy int64, sameCommand bool) (int64, int64, bool) {
	if panelGeneration != nodeGeneration || nodeRevision < panelRevision || nodeRevision == panelRevision && sameCommand || nodeRevision >= math.MaxInt64-1 || panelPolicy < 1 || nodePolicy >= math.MaxInt64-1 {
		return 0, 0, false
	}
	return nodeRevision, max(panelPolicy, nodePolicy) + 1, true
}

func (s *WireGuardStore) RebasePolicyTx(ctx context.Context, tx pgx.Tx, id, node, resource, nodeCommand string, nodeGeneration, nodeRevision, nodePolicy int64, build func(WGPolicyBinding) (wgpolicy.Snapshot, error)) (WGPlacement, bool, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPlacement{}, false, e
	}
	if !validID(id) || !validID(node) || !validID(resource) || build == nil {
		return WGPlacement{}, false, ErrWGInvalid
	}
	v, e := lockedWGPlacement(ctx, tx, node, resource)
	if e != nil {
		return WGPlacement{}, false, e
	}
	if v.State != "active" && v.State != "pending" || !v.Policy.Valid() {
		return v.WGPlacement, false, nil
	}
	if busy, e := wgRekeyInFlight(ctx, tx, node, resource); e != nil {
		return WGPlacement{}, false, e
	} else if busy {
		return v.WGPlacement, false, nil
	}
	panelPolicy := v.Policy.Spec().Revision
	base, policy, ok := RebaseTarget(v.Generation, v.Revision, panelPolicy, nodeGeneration, nodeRevision, nodePolicy, nodeCommand == v.Command.ID)
	if !ok {
		return v.WGPlacement, false, nil
	}
	b, e := s.PolicyBindingTx(ctx, tx, node, resource)
	if e != nil {
		return WGPlacement{}, false, e
	}
	if b.Generation != v.Generation || b.Revision != panelPolicy {
		return WGPlacement{}, false, ErrWGConflict
	}
	b.Revision = policy
	p, e := build(b)
	if e != nil {
		return WGPlacement{}, false, e
	}
	out, e := s.updatePolicyTx(ctx, tx, id, v.Generation, base, policy-1, v.Revision, panelPolicy, p)
	if e != nil {
		return WGPlacement{}, false, e
	}
	return out, true, nil
}
