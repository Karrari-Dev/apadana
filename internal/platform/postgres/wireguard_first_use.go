package postgres

import (
	"bytes"
	"context"
	"sort"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"github.com/jackc/pgx/v5"
)

func (s *WireGuardStore) RecordFirstUseBatchTx(ctx context.Context, tx pgx.Tx, node string, facts []wgpolicy.FirstUseEvidence) ([][32]byte, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return nil, e
	}
	if !validID(node) || len(facts) < 1 || len(facts) > 32 {
		return nil, ErrWGInvalid
	}
	type item struct {
		fact   wgpolicy.FirstUseEvidence
		digest [32]byte
	}
	items := make([]item, len(facts))
	digests := make([][32]byte, len(facts))
	seen := map[string]bool{}
	for n, f := range facts {
		raw, d, e := wgpolicy.CanonicalFirstUse(f)
		clear(raw)
		if e != nil || f.NodeID != node || seen[f.UserID] {
			return nil, ErrWGInvalid
		}
		seen[f.UserID] = true
		items[n] = item{f, d}
		digests[n] = d
	}

	sort.Slice(items, func(i, j int) bool { return items[i].fact.ResourceID < items[j].fact.ResourceID })
	for _, it := range items {
		f := it.fact
		var peer string
		e := tx.QueryRow(ctx, `SELECT resource_id::text FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2 FOR SHARE`, node, f.ResourceID).Scan(&peer)
		if e != nil {
			return nil, wgError(ctx, e)
		}
	}
	for _, it := range items {
		if e := s.verifyFirstUseEvidenceTx(ctx, tx, it.fact); e != nil {
			return nil, e
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].fact.UserID < items[j].fact.UserID })
	for _, it := range items {
		f := it.fact
		var first int64
		e := tx.QueryRow(ctx, `SELECT first_observed_unix FROM wireguard_user_meters WHERE user_id=$1 AND meter_epoch=$2 FOR UPDATE`, f.UserID, f.MeterEpoch).Scan(&first)
		if e != nil {
			return nil, wgError(ctx, e)
		}
		if first != 0 && first != f.ObservedUnix {
			return nil, ErrWGConflict
		}
		if first == 0 {
			if _, e = tx.Exec(ctx, `UPDATE wireguard_user_meters SET first_observed_unix=$3 WHERE user_id=$1 AND meter_epoch=$2 AND first_observed_unix=0`, f.UserID, f.MeterEpoch, f.ObservedUnix); e != nil {
				return nil, wgError(ctx, e)
			}
		}
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	return digests, nil
}

func (s *WireGuardStore) verifyFirstUseEvidenceTx(ctx context.Context, tx pgx.Tx, f wgpolicy.FirstUseEvidence) error {
	proof, e := readWGCommandProof(ctx, tx, f.CommandID)
	if e != nil {
		return e
	}
	d := proof.decoded
	c := d.Envelope
	if !d.Policy.Valid() || c.Operation != "ensure" || c.NodeID != f.NodeID || c.ResourceID != f.ResourceID || c.Generation != f.Generation || c.Revision != f.CommandRevision || d.Digest != f.CommandDigest || d.Policy.Digest() != f.PolicyDigest {
		return ErrWGConflict
	}
	if e = s.verifyWGPolicyCommand(ctx, tx, d); e != nil {
		return e
	}
	p := d.Policy.Spec()
	if p.UserID != f.UserID || p.MeterEpoch != f.MeterEpoch || p.Lifetime != f.Lifetime || p.Revision != f.PolicyRevision || p.ExpiryMode != "first_connection" || p.FirstObservedUnix != 0 && p.FirstObservedUnix != f.ObservedUnix {
		return ErrWGConflict
	}
	if _, e = d.Policy.EffectiveDeadline(f.ObservedUnix); e != nil {
		return ErrWGInvalid
	}
	origin, e := s.wgGenerationEnsure(ctx, tx, f.NodeID, f.ResourceID, f.Generation)
	if e != nil {
		return e
	}
	if origin.proofID != f.Lifetime {
		return ErrWGConflict
	}
	var current accounting.Sample
	var baseline bool
	e = tx.QueryRow(ctx, `SELECT a.sequence,a.upload_bytes,a.download_bytes,a.terminal,
 a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal
 FROM accounting_lifetimes a JOIN user_wireguard_bindings b ON b.user_resource_id=a.user_id AND b.node_id=a.node_id AND b.peer_resource_id=$4
 JOIN user_locations l ON l.node_id=a.node_id AND l.id=1 AND l.is_main
 WHERE a.lifetime=$1 AND a.node_id=$2 AND a.user_id=$3 AND a.protocol='wireguard'`, f.Lifetime, f.NodeID, f.UserID, f.ResourceID).Scan(&current.Sequence, &current.UploadBytes, &current.DownloadBytes, &current.Terminal, &baseline)
	if e != nil {
		return wgError(ctx, e)
	}
	current.Lifetime = f.Lifetime

	if !baseline || current.Sequence < f.Sample.Sequence {
		return ErrWGConflict
	}
	r, e := accounting.Advance(&f.Sample, current)
	if e != nil || r.Stale || !bytes.Equal([]byte(current.Lifetime), []byte(f.Sample.Lifetime)) {
		return ErrWGConflict
	}
	return nil
}
