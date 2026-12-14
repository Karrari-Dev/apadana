package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
)

func (s *WireGuardStore) PolicyBindingTx(ctx context.Context, tx pgx.Tx, node, resource string) (WGPolicyBinding, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPolicyBinding{}, e
	}
	if !validID(node) || !validID(resource) {
		return WGPolicyBinding{}, ErrWGInvalid
	}
	v, e := lockedWGPlacement(ctx, tx, node, resource)
	if e != nil {
		return WGPolicyBinding{}, e
	}
	if e = s.ensureWGHistory(ctx, tx, v); e != nil {
		return WGPolicyBinding{}, e
	}
	ensure, e := s.wgGenerationEnsure(ctx, tx, node, resource, v.Generation)
	if e != nil {
		return WGPolicyBinding{}, e
	}
	var user string
	e = tx.QueryRow(ctx, `SELECT b.user_resource_id::text FROM user_wireguard_bindings b JOIN user_accounts u ON u.resource_id=b.user_resource_id JOIN accounting_lifetimes a ON a.user_id=b.user_resource_id AND a.node_id=b.node_id AND a.lifetime=$3 AND a.protocol='wireguard' AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal WHERE b.node_id=$1 AND b.peer_resource_id=$2 AND b.is_current`, node, resource, ensure.proofID).Scan(&user)
	if e != nil {
		return WGPolicyBinding{}, wgError(ctx, e)
	}
	if !validID(user) || user == resource {
		return WGPolicyBinding{}, ErrWGStorage
	}
	b := WGPolicyBinding{UserID: user, NodeID: node, ResourceID: resource, Lifetime: ensure.proofID, Generation: v.Generation}
	e = tx.QueryRow(ctx, `SELECT meter_epoch::text FROM wireguard_user_meters WHERE user_id=$1`, user).Scan(&b.MeterEpoch)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return WGPolicyBinding{}, wgError(ctx, e)
	}
	if v.Policy.Valid() {
		p := v.Policy.Spec()
		if p.UserID != user || p.Lifetime != ensure.proofID || p.MeterEpoch != b.MeterEpoch {
			return WGPolicyBinding{}, ErrWGStorage
		}
		b.Revision = p.Revision
	}
	return b, nil
}
