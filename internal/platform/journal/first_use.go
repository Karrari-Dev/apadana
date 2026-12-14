package journal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const firstUseSchemaSQL = `
CREATE TABLE first_use_evidence(
 user_id TEXT PRIMARY KEY NOT NULL REFERENCES policy_user_meters(user_id),
 meter_epoch TEXT UNIQUE NOT NULL REFERENCES policy_user_meters(meter_epoch),
 observed_unix INTEGER NOT NULL CHECK(observed_unix BETWEEN 1 AND 253402300799),
 command_id TEXT NOT NULL REFERENCES wireguard_policy_commands(command_id),
 lifetime TEXT NOT NULL REFERENCES counter_spool(lifetime),
 canonical_evidence BLOB NOT NULL CHECK(length(canonical_evidence) BETWEEN 1 AND 4096),
 digest BLOB UNIQUE NOT NULL CHECK(length(digest)=32 AND digest<>zeroblob(32))
) STRICT;
CREATE TRIGGER first_use_evidence_meter BEFORE INSERT ON first_use_evidence
WHEN NOT EXISTS(SELECT 1 FROM policy_user_meters m WHERE m.user_id=NEW.user_id AND m.meter_epoch=NEW.meter_epoch AND (m.first_observed=0 OR m.first_observed=NEW.observed_unix))
BEGIN SELECT RAISE(ABORT,'journal first-use meter conflict'); END;
CREATE TRIGGER first_use_evidence_immutable BEFORE UPDATE ON first_use_evidence
BEGIN SELECT RAISE(ABORT,'journal first-use evidence is immutable'); END;
CREATE TRIGGER first_use_evidence_no_delete BEFORE DELETE ON first_use_evidence
BEGIN SELECT RAISE(ABORT,'journal first-use evidence cannot be deleted'); END;
CREATE TABLE first_use_acknowledged(
 digest BLOB PRIMARY KEY NOT NULL REFERENCES first_use_evidence(digest) CHECK(length(digest)=32 AND digest<>zeroblob(32))
) STRICT;
CREATE TRIGGER first_use_ack_immutable BEFORE UPDATE ON first_use_acknowledged
BEGIN SELECT RAISE(ABORT,'journal first-use ACK is immutable'); END;
CREATE TRIGGER first_use_ack_no_delete BEFORE DELETE ON first_use_acknowledged
BEGIN SELECT RAISE(ABORT,'journal first-use ACK cannot be deleted'); END;
CREATE TRIGGER first_use_meter_insert BEFORE INSERT ON policy_user_meters
WHEN NEW.first_observed<>0
BEGIN SELECT RAISE(ABORT,'journal first-use requires causal evidence'); END;
CREATE TRIGGER first_use_meter_update BEFORE UPDATE OF first_observed ON policy_user_meters
WHEN NEW.first_observed<>0 AND NOT EXISTS(SELECT 1 FROM first_use_evidence e WHERE e.user_id=NEW.user_id AND e.meter_epoch=NEW.meter_epoch AND e.observed_unix=NEW.first_observed)
BEGIN SELECT RAISE(ABORT,'journal first-use requires causal evidence'); END;
`

func (s *Store) verifyFirstUseHistoryTx(ctx context.Context, tx *sql.Tx, e wgpolicy.FirstUseEvidence, incoming bool) error {
	if _, _, err := wgpolicy.CanonicalFirstUse(e); err != nil || e.NodeID != s.nodeID {
		return ErrConflict
	}
	r, err := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM wireguard_policy_commands WHERE command_id=?`, e.CommandID))
	if err != nil {
		return ErrConflict
	}
	spec := r.state.Snapshot.Spec()
	if r.state.CommandID != e.CommandID || r.resource != e.ResourceID || r.generation != e.Generation || r.commandRevision != e.CommandRevision || r.policyRevision != e.PolicyRevision || r.user != e.UserID || r.lifetime != e.Lifetime || r.state.CommandDigest != e.CommandDigest || r.state.Snapshot.Digest() != e.PolicyDigest || spec.NodeID != s.nodeID || spec.MeterEpoch != e.MeterEpoch || spec.ExpiryMode != "first_connection" {
		return ErrConflict
	}
	if _, err := r.state.Snapshot.EffectiveDeadline(e.ObservedUnix); err != nil {
		return ErrConflict
	}
	rec, err := readRecord(ctx, tx, e.CommandID)
	if err != nil || rec.commandID != e.CommandID || rec.resourceID != e.ResourceID || rec.generation != e.Generation || rec.revision != e.CommandRevision || !bytes.Equal(rec.digest, e.CommandDigest[:]) || rec.operation != "ensure" && rec.operation != "remove" || rec.state != "pending" && rec.state != "completed" && rec.state != "superseded" {
		return ErrConflict
	}
	var peerResource string
	var peerGeneration int64
	var stamp []byte
	err = tx.QueryRowContext(ctx, `SELECT m.resource_id,m.generation,p.interface_identity FROM peer_command_bindings m JOIN peer_bindings p ON p.resource_id=m.resource_id AND p.generation=m.generation WHERE m.command_id=?`, e.CommandID).Scan(&peerResource, &peerGeneration, &stamp)
	if err != nil || peerResource != e.ResourceID || peerGeneration != e.Generation || !bytes.Equal(stamp, r.state.InterfaceIdentity[:]) {
		return ErrConflict
	}
	if err := counterCommandAssociation(ctx, tx, e.CommandID, e.Lifetime); err != nil {
		return ErrConflict
	}
	c, err := s.readCounter(ctx, tx, e.Lifetime)
	if err != nil || c.Binding.NodeID != e.NodeID || c.Binding.UserID != e.UserID || c.Binding.ResourceID != e.ResourceID || c.Binding.Generation != e.Generation || c.Binding.Protocol != "wireguard" {
		return ErrConflict
	}
	if _, err := accounting.Advance(&c.Baseline, e.Sample); err != nil || e.Sample.UploadBytes <= c.Baseline.UploadBytes && e.Sample.DownloadBytes <= c.Baseline.DownloadBytes {
		return ErrConflict
	}
	if incoming && e.Sample.Sequence == c.latest.Sequence+1 {
		if _, err := accounting.Advance(&c.latest, e.Sample); err != nil {
			return ErrConflict
		}
		return nil
	}
	if e.Sample.Sequence > c.latest.Sequence || e.Sample.UploadBytes > c.latest.UploadBytes || e.Sample.DownloadBytes > c.latest.DownloadBytes || e.Sample.Terminal && !c.latest.Terminal {
		return ErrConflict
	}
	if e.Sample.Sequence == c.latest.Sequence && e.Sample != c.latest {
		return ErrConflict
	}
	return nil
}

func (s *Store) readFirstUseTx(ctx context.Context, tx *sql.Tx, digest [32]byte) (wgpolicy.FirstUseEvidence, error) {
	var user, epoch, commandID, lifetime string
	var observed int64
	var raw, storedDigest []byte
	err := tx.QueryRowContext(ctx, `SELECT user_id,meter_epoch,observed_unix,command_id,lifetime,canonical_evidence,digest FROM first_use_evidence WHERE digest=?`, digest[:]).Scan(&user, &epoch, &observed, &commandID, &lifetime, &raw, &storedDigest)
	if err != nil {
		return wgpolicy.FirstUseEvidence{}, ErrConflict
	}
	e, err := wgpolicy.DecodeFirstUse(raw)
	if err != nil {
		return wgpolicy.FirstUseEvidence{}, ErrConflict
	}
	canonical, actual, err := wgpolicy.CanonicalFirstUse(e)
	if err != nil || !bytes.Equal(raw, canonical) || actual != digest || !bytes.Equal(storedDigest, digest[:]) || user != e.UserID || epoch != e.MeterEpoch || observed != e.ObservedUnix || commandID != e.CommandID || lifetime != e.Lifetime {
		return wgpolicy.FirstUseEvidence{}, ErrConflict
	}
	var meterFirst int64
	var meterEpoch string
	if tx.QueryRowContext(ctx, `SELECT meter_epoch,first_observed FROM policy_user_meters WHERE user_id=?`, user).Scan(&meterEpoch, &meterFirst) != nil || meterEpoch != e.MeterEpoch || meterFirst != e.ObservedUnix {
		return wgpolicy.FirstUseEvidence{}, ErrConflict
	}
	if err := s.verifyFirstUseHistoryTx(ctx, tx, e, false); err != nil {
		return wgpolicy.FirstUseEvidence{}, err
	}
	return e, nil
}

func (s *Store) insertFirstUseTx(ctx context.Context, tx *sql.Tx, r policyRow, observed int64, sample accounting.Sample) error {
	spec := r.state.Snapshot.Spec()
	e := wgpolicy.FirstUseEvidence{Version: 1, NodeID: s.nodeID, CommandID: r.state.CommandID, UserID: spec.UserID, ResourceID: spec.ResourceID, MeterEpoch: spec.MeterEpoch, Lifetime: spec.Lifetime, CommandRevision: r.commandRevision, Generation: spec.Generation, PolicyRevision: spec.Revision, ObservedUnix: observed, CommandDigest: r.state.CommandDigest, PolicyDigest: r.state.Snapshot.Digest(), Sample: sample}
	canonical, digest, err := wgpolicy.CanonicalFirstUse(e)
	if err != nil {
		return ErrConflict
	}
	if err := s.verifyFirstUseHistoryTx(ctx, tx, e, true); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO first_use_evidence(user_id,meter_epoch,observed_unix,command_id,lifetime,canonical_evidence,digest) VALUES(?,?,?,?,?,?,?)`, e.UserID, e.MeterEpoch, e.ObservedUnix, e.CommandID, e.Lifetime, canonical, digest[:])
	return err
}

func (s *Store) PendingFirstUseBatch(ctx context.Context, limit int) (out []wgpolicy.FirstUseEvidence, err error) {
	defer func() {
		if err != nil {
			out = nil
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || limit < 1 || limit > wgpolicy.MaxFirstUseBatch {
		return nil, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return nil, err
	}
	limited, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(limited, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(limited, `SELECT e.digest FROM policy_user_meters m LEFT JOIN first_use_evidence e ON e.user_id=m.user_id LEFT JOIN first_use_acknowledged a ON a.digest=e.digest WHERE (m.first_observed>0 AND (e.digest IS NULL OR e.meter_epoch<>m.meter_epoch OR e.observed_unix<>m.first_observed OR a.digest IS NULL)) OR (m.first_observed=0 AND e.digest IS NOT NULL) ORDER BY m.user_id LIMIT ?`, limit)
	if e != nil {
		return nil, e
	}
	digests := make([][32]byte, 0, limit)
	for rows.Next() {
		var raw []byte
		if e := rows.Scan(&raw); e != nil || len(raw) != 32 {
			_ = rows.Close()
			return nil, ErrConflict
		}
		var d [32]byte
		copy(d[:], raw)
		digests = append(digests, d)
	}
	e = rows.Err()
	closeErr := rows.Close()
	if e != nil {
		return nil, e
	}
	if closeErr != nil {
		return nil, closeErr
	}
	out = make([]wgpolicy.FirstUseEvidence, 0, len(digests))
	for _, digest := range digests {
		e, err := s.readFirstUseTx(limited, tx, digest)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if e := tx.Commit(); e != nil {
		return nil, e
	}
	return out, nil
}

func (s *Store) AcknowledgeFirstUseBatch(ctx context.Context, digests [][32]byte) (err error) {
	defer func() { err = policyError(ctx, err) }()
	if s == nil || ctx == nil || len(digests) < 1 || len(digests) > wgpolicy.MaxFirstUseBatch {
		return accounting.ErrInvalid
	}
	digests = append([][32]byte(nil), digests...)
	seen := make(map[[32]byte]bool, len(digests))
	for _, d := range digests {
		if d == ([32]byte{}) || seen[d] {
			return accounting.ErrInvalid
		}
		seen[d] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.counterReady(ctx); err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(limited, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	for _, d := range digests {
		if _, e := s.readFirstUseTx(limited, tx, d); e != nil {
			return e
		}
		var found []byte
		e := tx.QueryRowContext(limited, `SELECT digest FROM first_use_acknowledged WHERE digest=?`, d[:]).Scan(&found)
		if e == nil {
			if !bytes.Equal(found, d[:]) {
				return ErrConflict
			}
			continue
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if _, e = tx.ExecContext(limited, `INSERT INTO first_use_acknowledged(digest) VALUES(?)`, d[:]); e != nil {
			return e
		}
	}
	return tx.Commit()
}
