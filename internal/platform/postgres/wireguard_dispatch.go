package postgres

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

type WGDispatchMaterial struct {
	Lifetime, UserID, NodeID, ResourceID string
	Generation                           int64
	PSKBinding                           secretbox.Binding
	PSKEnvelope                          secretbox.Envelope
	Policy                               wgpolicy.Snapshot
}

func (WGDispatchMaterial) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[REDACTED WGDispatchMaterial]")
}
func (WGDispatchMaterial) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED WGDispatchMaterial]"`), nil
}

func (s *WireGuardStore) AppliedEnsures(ctx context.Context, nodeID string, limit, offset int) ([]Delivery, error) {
	if s == nil || s.pool == nil || ctx == nil || !validID(nodeID) || limit < 1 || limit > 256 || offset < 0 {
		return nil, ErrWGInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT c.id::text, c.node_id::text, c.resource_id::text, c.generation, c.revision, c.operation, c.payload, c.digest
FROM sync_commands c
JOIN wireguard_placements p ON p.node_id=c.node_id AND p.resource_id=c.resource_id AND p.command_id=c.id AND p.state='active'
WHERE c.node_id=$1 AND c.state='applied' AND c.operation='ensure' AND c.completed_lease_token IS NOT NULL AND c.finished_at IS NOT NULL
ORDER BY c.finished_at, c.id
LIMIT $2 OFFSET $3`, nodeID, limit, offset)
	if err != nil {
		return nil, wgError(ctx, err)
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var v Delivery
		if err = rows.Scan(&v.ID, &v.NodeID, &v.ResourceID, &v.Generation, &v.Revision, &v.Operation, &v.Payload, &v.Digest); err != nil {
			return nil, wgError(ctx, err)
		}
		out = append(out, v)
	}
	return out, wgError(ctx, rows.Err())
}

func (s *WireGuardStore) AppliedMaterialTx(ctx context.Context, tx pgx.Tx, d Delivery) (WGDispatchMaterial, error) {
	return s.dispatchMaterial(ctx, tx, d, true)
}

func (s *WireGuardStore) DispatchMaterialTx(ctx context.Context, tx pgx.Tx, d Delivery) (WGDispatchMaterial, error) {
	return s.dispatchMaterial(ctx, tx, d, false)
}

func (s *WireGuardStore) dispatchMaterial(ctx context.Context, tx pgx.Tx, d Delivery, applied bool) (WGDispatchMaterial, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGDispatchMaterial{}, err
	}
	decoded, err := wireguard.DecodePeerCommand(d.Command)
	if err != nil || !bytes.Equal(d.Payload, decoded.Envelope.Payload) || !bytes.Equal(d.Digest, decoded.Digest[:]) || applied && d.Operation != "ensure" || !applied && (!validID(d.LeaseToken) || d.LeaseUntil.IsZero() || d.LeaseUntil.Year() < 1 || d.LeaseUntil.Year() > 9999 || d.Attempts < 1) {
		return WGDispatchMaterial{}, ErrWGInvalid
	}
	if err := s.nativeEpochLost(ctx, tx, d.NodeID, d.ResourceID, d.Generation); err != nil {
		return WGDispatchMaterial{}, err
	}
	var current bool
	if applied {
		err = tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM sync_commands c JOIN sync_resources r
 ON r.node_id=c.node_id AND r.resource_id=c.resource_id AND r.command_id=c.id AND r.digest=c.digest
 JOIN wireguard_placements p ON p.node_id=c.node_id AND p.resource_id=c.resource_id AND p.command_id=c.id AND p.state='active'
 WHERE c.id=$1 AND c.node_id=$2 AND c.resource_id=$3 AND c.generation=$4 AND c.revision=$5
 AND c.operation='ensure' AND c.digest=$6 AND c.state='applied' AND c.completed_lease_token IS NOT NULL AND c.finished_at IS NOT NULL)`,
			d.ID, d.NodeID, d.ResourceID, d.Generation, d.Revision, d.Digest).Scan(&current)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM sync_commands c JOIN sync_resources r
 ON r.node_id=c.node_id AND r.resource_id=c.resource_id AND r.command_id=c.id AND r.digest=c.digest
 WHERE c.id=$1 AND c.node_id=$2 AND c.resource_id=$3 AND c.generation=$4 AND c.revision=$5
 AND c.operation=$6 AND c.digest=$7 AND c.state='leased' AND c.lease_token=$8
 AND c.lease_until=$9 AND c.lease_until>clock_timestamp() AND c.attempts=$10
 AND (c.recovery_attempt IS NOT NULL)=$11 AND (NOT $11 OR (c.recovery_attempt=c.attempts
 AND (c.operation='remove' OR c.generation>1 OR c.revision>1 OR EXISTS(SELECT 1 FROM wireguard_initial_retry_targets t JOIN user_wireguard_actions a ON a.kind='retry'
 AND a.user_id=t.user_id AND a.parent_ids[1]=t.command_id AND a.parent_digests[1]=t.digest
 WHERE t.command_id=c.id AND t.digest=c.digest AND a.retry_after_attempts=c.attempts-1)))))`,
			d.ID, d.NodeID, d.ResourceID, d.Generation, d.Revision, d.Operation, d.Digest, d.LeaseToken, d.LeaseUntil, d.Attempts, d.RecoveryProofRequired).Scan(&current)
	}
	if err != nil {
		return WGDispatchMaterial{}, wgError(ctx, err)
	}
	if !current {
		return WGDispatchMaterial{}, wgError(ctx, ErrLeaseLost)
	}

	var ensure wgOperationRow
	if d.Operation == "ensure" {
		ensure, err = s.wgGenerationEnsure(ctx, tx, d.NodeID, d.ResourceID, d.Generation)
		if err == nil && decoded.Purpose == "policy" {
			var policyOp wgOperationRow
			policyOp, err = s.loadWGOperation(ctx, tx, d.ID)
			if err == nil && (policyOp.input.Kind != "policy" || policyOp.proofID != d.ID || policyOp.proof.Digest != decoded.Digest) {
				err = ErrWGStorage
			}
		} else if err == nil && (ensure.proofID != d.ID || ensure.proof.Digest != decoded.Digest) {
			err = ErrWGStorage
		}
	} else {
		var remove wgOperationRow
		remove, err = s.loadWGOperation(ctx, tx, d.ID)
		if err == nil && (remove.proofID != d.ID || remove.proof.Digest != decoded.Digest || remove.proof.Envelope.Operation != "remove") {
			err = ErrWGStorage
		}
		if err == nil {
			ensure, err = s.verifyWGRemoveLineage(ctx, tx, decoded)
		}
	}
	if err != nil {
		return WGDispatchMaterial{}, wgError(ctx, err)
	}
	if ensure.input.Intent == nil || !validID(ensure.proofID) {
		return WGDispatchMaterial{}, ErrWGStorage
	}

	var user string
	err = tx.QueryRow(ctx, `SELECT b.user_resource_id::text FROM user_wireguard_bindings b
 JOIN accounting_lifetimes a ON a.lifetime=$3 AND a.node_id=b.node_id
 AND a.user_id=b.user_resource_id AND a.protocol='wireguard'
 AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0
 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal
 WHERE b.node_id=$1 AND b.peer_resource_id=$2`, d.NodeID, d.ResourceID, ensure.proofID).Scan(&user)
	if err != nil {
		return WGDispatchMaterial{}, wgError(ctx, err)
	}
	if !validID(user) || user == d.ResourceID {
		return WGDispatchMaterial{}, ErrWGStorage
	}
	out := WGDispatchMaterial{Lifetime: ensure.proofID, UserID: user, NodeID: d.NodeID, ResourceID: d.ResourceID, Generation: d.Generation}
	if decoded.Policy.Valid() {
		b := decoded.Policy.Spec()
		if b.UserID != user || b.Lifetime != ensure.proofID {
			return WGDispatchMaterial{}, ErrWGStorage
		}
		out.Policy = decoded.Policy
	}
	if d.Operation == "ensure" {
		intent := ensure.input.Intent
		ref := decoded.Peer.PresharedKeyRef
		if ref == nil || intent.PSKBinding.SecretID != ref.ID || intent.PSKBinding.Version != ref.Version || intent.PSKBinding.NodeID != d.NodeID || intent.PSKBinding.ResourceID != d.ResourceID || intent.PSKBinding.Generation != d.Generation || intent.PSKBinding.CredentialRevision != decoded.Peer.CredentialRevision || intent.PSKBinding.Kind != secretbox.KindWireGuardPSK {
			return WGDispatchMaterial{}, ErrWGStorage
		}
		out.PSKBinding, out.PSKEnvelope = intent.PSKBinding, intent.PSKEnvelope
	}
	if err := ctx.Err(); err != nil {
		return WGDispatchMaterial{}, err
	}
	return out, nil
}
