package postgres

import (
	"apadana.local/apadana/internal/domain/wgpolicy"
	"context"
	"github.com/jackc/pgx/v5"
	"math"
)

func (s *WireGuardStore) ResumePolicyTx(ctx context.Context, tx pgx.Tx, v WGProvision, gen, rev int64, p wgpolicy.Snapshot) (WGPlacement, error) {
	if !p.Valid() {
		return WGPlacement{}, ErrWGInvalid
	}
	return s.resumePolicyTx(ctx, tx, v, gen, rev, p)
}
func (s *WireGuardStore) RekeyPolicyTx(ctx context.Context, tx pgx.Tx, v WGProvision, remove string, gen, rev int64, p wgpolicy.Snapshot) (WGPlacement, error) {
	if !p.Valid() {
		return WGPlacement{}, ErrWGInvalid
	}
	return s.rekeyPolicyTx(ctx, tx, v, remove, gen, rev, p)
}
func (s *WireGuardStore) validateWGTransitionPolicy(ctx context.Context, tx pgx.Tx, old wgPlacementRow, p wgpolicy.Snapshot, v WGProvision) error {
	b := p.Spec()
	pr := int64(0)
	if old.Policy.Valid() {
		pr = old.Policy.Spec().Revision
	}
	if pr == math.MaxInt64 || b.Revision != pr+1 || b.NodeID != old.NodeID || b.ResourceID != old.ResourceID || b.Generation != v.Generation || b.Lifetime != v.CommandID {
		return ErrWGConflict
	}
	var matches bool
	e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3 AND is_current)`, b.UserID, b.NodeID, b.ResourceID).Scan(&matches)
	if e != nil {
		return wgError(ctx, e)
	}
	if !matches {
		return ErrWGConflict
	}
	if old.Policy.Valid() && (old.Policy.Spec().UserID != b.UserID || old.Policy.Spec().MeterEpoch != b.MeterEpoch) {
		return ErrWGConflict
	}
	return s.validateNewPolicy(ctx, tx, p)
}
