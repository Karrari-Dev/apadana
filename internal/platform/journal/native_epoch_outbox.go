package journal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"apadana.local/apadana/internal/domain/wgepoch"
)

func (s *Store) readEpochLossTx(ctx context.Context, tx *sql.Tx, digest [32]byte) (wgepoch.EpochLoss, error) {
	var raw, stored []byte
	var recovery, resource, commandID string
	var generation int64
	err := tx.QueryRowContext(ctx, `SELECT digest,recovery_id,resource_id,generation,command_id,canonical_evidence FROM native_epoch_loss_evidence WHERE digest=?`, digest[:]).Scan(&stored, &recovery, &resource, &generation, &commandID, &raw)
	if err != nil {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	e, err := wgepoch.DecodeLoss(raw)
	if err != nil {
		return e, ErrConflict
	}
	canonical, actual, err := wgepoch.CanonicalLoss(e)
	if err != nil || actual != digest || !bytes.Equal(stored, digest[:]) || !bytes.Equal(raw, canonical) || e.OldEpoch.NodeID != s.nodeID || e.RecoveryID != recovery || e.Resource.ResourceID != resource || e.Resource.Generation != generation || e.Resource.Command.ID != commandID {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	r, err := readRecoveryRecord(ctx, tx, recovery)
	if err != nil || r.InterfaceID != e.OldEpoch.InterfaceID || r.OldEpochID != e.OldEpoch.EpochID || r.CurrentBootID != e.CurrentBootID {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	var epochRaw []byte
	var epochIface, mappedEpoch string
	if tx.QueryRowContext(ctx, `SELECT interface_id,canonical_epoch FROM native_epochs WHERE epoch_id=?`, r.OldEpochID).Scan(&epochIface, &epochRaw) != nil {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	var epoch wgepoch.NativeEpoch
	if json.Unmarshal(epochRaw, &epoch) != nil || epoch != e.OldEpoch || epochIface != r.InterfaceID {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	canonicalEpoch, _ := json.Marshal(epoch)
	if !bytes.Equal(epochRaw, canonicalEpoch) {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	if tx.QueryRowContext(ctx, `SELECT epoch_id FROM native_epoch_peers WHERE resource_id=? AND generation=?`, resource, generation).Scan(&mappedEpoch) != nil || mappedEpoch != epoch.EpochID {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	rec, err := readRecord(ctx, tx, commandID)
	if err != nil || rec.resourceID != resource || rec.generation != generation || rec.revision != e.Resource.Command.Revision || rec.operation != e.Resource.Command.Operation || !bytes.Equal(rec.digest, e.Resource.Command.Digest[:]) {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	peer, err := readPeerBinding(ctx, tx, s.nodeID, resource, generation)
	if err != nil || peer.State != "retired" || peer.InterfaceID != epoch.InterfaceID || peer.InterfaceIdentity != epoch.InterfaceIdentity || peer.PublicKey != e.Resource.PublicKey || peer.AddressIPv4.String() != e.Resource.AddressIPv4 || peer.CredentialRevision != e.Resource.CredentialRevision {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	if peer.PresharedKeyRef == nil {
		if e.Resource.PSKRefID != "" {
			return wgepoch.EpochLoss{}, ErrConflict
		}
	} else if peer.PresharedKeyRef.ID != e.Resource.PSKRefID || peer.PresharedKeyRef.Version != e.Resource.PSKRefVersion {
		return wgepoch.EpochLoss{}, ErrConflict
	}
	if old := e.Resource.Counter; old != nil {
		c, err := s.readCounter(ctx, tx, old.Baseline.Lifetime)

		if err != nil || c.Binding.UserID != old.UserID || c.Binding.ResourceID != resource || c.Binding.Generation != generation || c.Baseline != old.Baseline || c.latest != old.Latest {
			return wgepoch.EpochLoss{}, ErrConflict
		}
	}
	return e, nil
}

func (s *Store) PendingEpochLossBatch(ctx context.Context, limit int) (out []wgepoch.EpochLoss, err error) {
	defer func() {
		if err != nil {
			out = nil
			err = nativeEpochError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || limit < 1 || limit > wgepoch.MaxLossBatch {
		return nil, wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return nil, err
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(c, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(c, `SELECT e.digest FROM native_epoch_loss_evidence e LEFT JOIN native_epoch_loss_acknowledged a USING(digest) WHERE a.digest IS NULL ORDER BY e.recovery_id,e.resource_id,e.generation LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	digests := make([][32]byte, 0, limit)
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil || len(raw) != 32 {
			_ = rows.Close()
			return nil, ErrConflict
		}
		var d [32]byte
		copy(d[:], raw)
		digests = append(digests, d)
	}
	if err = closeNativeRows(rows); err != nil {
		return nil, err
	}
	out = make([]wgepoch.EpochLoss, 0, len(digests))
	for _, d := range digests {
		e, err := s.readEpochLossTx(c, tx, d)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, tx.Commit()
}

func (s *Store) AcknowledgeEpochLossBatch(ctx context.Context, digests [][32]byte) (err error) {
	defer func() { err = nativeEpochError(ctx, err) }()
	if s == nil || ctx == nil || len(digests) < 1 || len(digests) > wgepoch.MaxLossBatch {
		return wgepoch.ErrInvalid
	}
	digests = append([][32]byte(nil), digests...)
	seen := map[[32]byte]bool{}
	for _, d := range digests {
		if d == ([32]byte{}) || seen[d] {
			return wgepoch.ErrInvalid
		}
		seen[d] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range digests {
		if _, err = s.readEpochLossTx(c, tx, d); err != nil {
			return err
		}
		var found []byte
		err = tx.QueryRowContext(c, `SELECT digest FROM native_epoch_loss_acknowledged WHERE digest=?`, d[:]).Scan(&found)
		if err == nil {
			if !bytes.Equal(found, d[:]) {
				return ErrConflict
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err = tx.ExecContext(c, `INSERT INTO native_epoch_loss_acknowledged(digest) VALUES(?)`, d[:]); err != nil {
			return err
		}
	}
	return tx.Commit()
}
