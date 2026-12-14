package journal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
)

var ErrNativeEpochUnknown = errors.New("native epoch provenance is unknown")
var ErrNativeEpochLost = errors.New("native epoch was lost")
var ErrNativeEpochStorage = errors.New("native epoch storage unavailable")

const nativeEpochSQL = `
CREATE TABLE native_epochs(
 epoch_id TEXT PRIMARY KEY NOT NULL CHECK(length(epoch_id)=36),
 interface_id TEXT NOT NULL CHECK(length(interface_id)=36),
 canonical_epoch BLOB NOT NULL CHECK(length(canonical_epoch) BETWEEN 1 AND 1024)
) STRICT;
CREATE TRIGGER native_epoch_immutable BEFORE UPDATE ON native_epochs BEGIN SELECT RAISE(ABORT,'native epoch immutable'); END;
CREATE TRIGGER native_epoch_no_delete BEFORE DELETE ON native_epochs BEGIN SELECT RAISE(ABORT,'native epoch retained'); END;
CREATE TABLE native_epoch_current(
 interface_id TEXT PRIMARY KEY NOT NULL CHECK(length(interface_id)=36),
 epoch_id TEXT UNIQUE NOT NULL REFERENCES native_epochs(epoch_id)
) STRICT;
CREATE TABLE native_epoch_peers(
 resource_id TEXT NOT NULL,generation INTEGER NOT NULL,
 epoch_id TEXT NOT NULL REFERENCES native_epochs(epoch_id),
 PRIMARY KEY(resource_id,generation),
 FOREIGN KEY(resource_id,generation) REFERENCES peer_bindings(resource_id,generation)
) STRICT;
CREATE TRIGGER native_epoch_peer_immutable BEFORE UPDATE ON native_epoch_peers BEGIN SELECT RAISE(ABORT,'native peer epoch immutable'); END;
CREATE TRIGGER native_epoch_peer_no_delete BEFORE DELETE ON native_epoch_peers BEGIN SELECT RAISE(ABORT,'native peer epoch retained'); END;
CREATE TABLE native_epoch_losses(
 recovery_id TEXT PRIMARY KEY NOT NULL CHECK(length(recovery_id)=36),
 interface_id TEXT NOT NULL CHECK(length(interface_id)=36),
 epoch_id TEXT UNIQUE NOT NULL REFERENCES native_epochs(epoch_id),
 current_boot_id TEXT NOT NULL CHECK(length(current_boot_id)=36),
 snapshot_digest BLOB NOT NULL CHECK(length(snapshot_digest)=32 AND snapshot_digest<>zeroblob(32)),
 resource_count INTEGER NOT NULL CHECK(resource_count BETWEEN 0 AND 16384)
) STRICT;
CREATE TRIGGER native_loss_immutable BEFORE UPDATE ON native_epoch_losses BEGIN SELECT RAISE(ABORT,'native loss immutable'); END;
CREATE TRIGGER native_loss_no_delete BEFORE DELETE ON native_epoch_losses BEGIN SELECT RAISE(ABORT,'native loss retained'); END;
CREATE TABLE native_epoch_loss_evidence(
 digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32 AND digest<>zeroblob(32)),
 recovery_id TEXT NOT NULL REFERENCES native_epoch_losses(recovery_id),
 resource_id TEXT NOT NULL,generation INTEGER NOT NULL,
 command_id TEXT NOT NULL REFERENCES inbox(command_id),
 canonical_evidence BLOB NOT NULL CHECK(length(canonical_evidence) BETWEEN 1 AND 8192),
 UNIQUE(resource_id,generation),
 FOREIGN KEY(resource_id,generation) REFERENCES peer_bindings(resource_id,generation)
) STRICT;
CREATE INDEX native_loss_recovery_resources ON native_epoch_loss_evidence(recovery_id,resource_id,generation);
CREATE INDEX native_current_peer_inventory ON peer_bindings(interface_id,resource_id,generation) WHERE state IN('reserved','active');
CREATE TRIGGER native_loss_evidence_immutable BEFORE UPDATE ON native_epoch_loss_evidence BEGIN SELECT RAISE(ABORT,'native loss evidence immutable'); END;
CREATE TRIGGER native_loss_evidence_no_delete BEFORE DELETE ON native_epoch_loss_evidence BEGIN SELECT RAISE(ABORT,'native loss evidence retained'); END;
CREATE TABLE native_epoch_loss_acknowledged(
 digest BLOB PRIMARY KEY NOT NULL REFERENCES native_epoch_loss_evidence(digest) CHECK(length(digest)=32)
) STRICT;
CREATE TRIGGER native_loss_ack_immutable BEFORE UPDATE ON native_epoch_loss_acknowledged BEGIN SELECT RAISE(ABORT,'native loss ACK immutable'); END;
CREATE TRIGGER native_loss_ack_no_delete BEFORE DELETE ON native_epoch_loss_acknowledged BEGIN SELECT RAISE(ABORT,'native loss ACK retained'); END;
CREATE TRIGGER native_peer_epoch_attach AFTER INSERT ON peer_bindings
WHEN EXISTS(SELECT 1 FROM native_epoch_current WHERE interface_id=NEW.interface_id)
BEGIN INSERT INTO native_epoch_peers SELECT NEW.resource_id,NEW.generation,epoch_id FROM native_epoch_current WHERE interface_id=NEW.interface_id; END;
CREATE TRIGGER native_peer_epoch_closed BEFORE INSERT ON peer_bindings
WHEN EXISTS(SELECT 1 FROM native_epoch_current n JOIN native_epoch_losses l USING(epoch_id) WHERE n.interface_id=NEW.interface_id)
BEGIN SELECT RAISE(ABORT,'native epoch lost'); END;
CREATE TRIGGER native_lost_peer_no_reactivate BEFORE UPDATE OF state ON peer_bindings
WHEN NEW.state<>'retired' AND EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.resource_id=NEW.resource_id AND e.generation=NEW.generation)
BEGIN SELECT RAISE(ABORT,'native epoch lost'); END;
CREATE TRIGGER native_lost_counter_no_sample BEFORE UPDATE OF latest_sequence,latest_up,latest_down,latest_terminal ON counter_spool
WHEN EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.resource_id=OLD.resource_id AND e.generation=OLD.generation)
BEGIN SELECT RAISE(ABORT,'native epoch lost'); END;
CREATE TRIGGER native_lost_counter_no_rebase BEFORE INSERT ON counter_spool
WHEN EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.resource_id=NEW.resource_id AND e.generation=NEW.generation)
BEGIN SELECT RAISE(ABORT,'native epoch lost'); END;
CREATE TRIGGER native_lost_command_no_insert BEFORE INSERT ON inbox
WHEN EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.resource_id=NEW.resource_id AND e.generation=NEW.generation)
BEGIN SELECT RAISE(ABORT,'native epoch lost'); END;
CREATE TRIGGER native_lost_command_no_complete BEFORE UPDATE OF state ON inbox
WHEN OLD.state<>'completed' AND NEW.state='completed' AND EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.resource_id=NEW.resource_id AND e.generation=NEW.generation)
BEGIN SELECT RAISE(ABORT,'native epoch lost'); END;
`

type NativeRecoverySnapshot struct {
	Epoch     *wgepoch.NativeEpoch
	State     string
	Resources []wgepoch.Resource
	Digest    [32]byte
}
type NativeEpochLossPlan struct {
	RecoveryID, InterfaceID, OldEpochID, CurrentBootID string
	ExpectedDigest                                     [32]byte
}
type NativeRecoveryRecord struct {
	RecoveryID, InterfaceID, OldEpochID, CurrentBootID string
	SnapshotDigest                                     [32]byte
	ResourceCount                                      int
}

func nativeEpochError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, e := range []error{context.Canceled, context.DeadlineExceeded, ErrClosed, ErrConflict, ErrWrongNode, ErrNativeEpochUnknown, ErrNativeEpochLost, wgepoch.ErrInvalid} {
		if errors.Is(err, e) {
			return e
		}
	}
	return ErrNativeEpochStorage
}

func readNativeEpoch(ctx context.Context, tx *sql.Tx, node, iface string) (*wgepoch.NativeEpoch, string, error) {
	var raw []byte
	var epochID, storedIface string
	var lost int
	err := tx.QueryRowContext(ctx, `SELECT e.epoch_id,e.interface_id,e.canonical_epoch,EXISTS(SELECT 1 FROM native_epoch_losses l WHERE l.epoch_id=e.epoch_id) FROM native_epoch_current c JOIN native_epochs e USING(epoch_id) WHERE c.interface_id=?`, iface).Scan(&epochID, &storedIface, &raw, &lost)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "unknown", nil
	}
	if err != nil {
		return nil, "", err
	}
	var e wgepoch.NativeEpoch
	if json.Unmarshal(raw, &e) != nil || !e.Valid() || e.NodeID != node || e.InterfaceID != iface || storedIface != iface || e.EpochID != epochID {
		return nil, "", ErrConflict
	}
	canonical, _ := json.Marshal(e)
	if !bytes.Equal(raw, canonical) {
		return nil, "", ErrConflict
	}
	state := "bound"
	if lost == 1 {
		state = "lost"
	} else if lost != 0 {
		return nil, "", ErrConflict
	}
	return &e, state, nil
}

func (s *Store) BindNativeEpoch(ctx context.Context, e wgepoch.NativeEpoch) (err error) {
	defer func() { err = nativeEpochError(ctx, err) }()
	if s == nil || ctx == nil || !e.Valid() {
		return wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return err
	}
	if e.NodeID != s.nodeID {
		return ErrWrongNode
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	old, state, err := readNativeEpoch(c, tx, s.nodeID, e.InterfaceID)
	if err != nil {
		return err
	}
	if old != nil && *old == e {
		if state == "lost" {
			return ErrNativeEpochLost
		}
		return tx.Commit()
	}
	if old != nil && (state != "lost" || old.BootID == e.BootID || old.EpochID == e.EpochID) {
		return ErrConflict
	}
	var live, unbound int
	if err = tx.QueryRowContext(c, `SELECT count(*) FROM peer_bindings WHERE interface_id=? AND state<>'retired'`, e.InterfaceID).Scan(&live); err != nil {
		return err
	}
	if old == nil {
		if live > 0 {
			return ErrNativeEpochUnknown
		}

		if err = tx.QueryRowContext(c, `SELECT count(*) FROM counter_spool c LEFT JOIN peer_bindings p ON p.resource_id=c.resource_id AND p.generation=c.generation WHERE c.latest_terminal=0 AND p.resource_id IS NULL`).Scan(&unbound); err != nil {
			return err
		}
		if unbound > 0 {
			return ErrNativeEpochUnknown
		}
	} else if live > 0 {
		return ErrConflict
	}
	raw, _ := json.Marshal(e)
	if _, err = tx.ExecContext(c, `INSERT INTO native_epochs(epoch_id,interface_id,canonical_epoch) VALUES(?,?,?)`, e.EpochID, e.InterfaceID, raw); err != nil {
		return err
	}
	if old == nil {
		_, err = tx.ExecContext(c, `INSERT INTO native_epoch_current(interface_id,epoch_id) VALUES(?,?)`, e.InterfaceID, e.EpochID)
	} else {
		_, err = tx.ExecContext(c, `UPDATE native_epoch_current SET epoch_id=? WHERE interface_id=? AND epoch_id=?`, e.EpochID, e.InterfaceID, old.EpochID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func readRecoveryRecord(ctx context.Context, tx *sql.Tx, id string) (NativeRecoveryRecord, error) {
	var r NativeRecoveryRecord
	var digest []byte
	err := tx.QueryRowContext(ctx, `SELECT recovery_id,interface_id,epoch_id,current_boot_id,snapshot_digest,resource_count FROM native_epoch_losses WHERE recovery_id=?`, id).Scan(&r.RecoveryID, &r.InterfaceID, &r.OldEpochID, &r.CurrentBootID, &digest, &r.ResourceCount)
	if err != nil {
		return r, err
	}
	if !command.ValidID(r.RecoveryID) || !command.ValidID(r.InterfaceID) || !command.ValidID(r.OldEpochID) || !command.ValidID(r.CurrentBootID) || len(digest) != 32 || r.ResourceCount < 0 || r.ResourceCount > wgepoch.MaxRecoveryPeers {
		return r, ErrConflict
	}
	copy(r.SnapshotDigest[:], digest)
	if r.SnapshotDigest == ([32]byte{}) {
		return r, ErrConflict
	}
	var actual int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM native_epoch_loss_evidence WHERE recovery_id=?`, id).Scan(&actual); err != nil {
		return r, err
	}
	if actual != r.ResourceCount {
		return r, ErrConflict
	}
	return r, nil
}

func (s *Store) RecordNativeEpochLoss(ctx context.Context, p NativeEpochLossPlan) (out NativeRecoveryRecord, err error) {
	defer func() {
		if err != nil {
			out = NativeRecoveryRecord{}
			err = nativeEpochError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(p.RecoveryID) || !command.ValidID(p.InterfaceID) || !command.ValidID(p.OldEpochID) || !command.ValidID(p.CurrentBootID) || p.ExpectedDigest == ([32]byte{}) {
		return out, wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	old, err := readRecoveryRecord(c, tx, p.RecoveryID)
	if err == nil {
		if old.InterfaceID != p.InterfaceID || old.OldEpochID != p.OldEpochID || old.CurrentBootID != p.CurrentBootID || old.SnapshotDigest != p.ExpectedDigest {
			return out, ErrConflict
		}
		return old, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	v, err := s.nativeRecoveryTx(c, tx, p.InterfaceID)
	if err != nil {
		return out, err
	}
	if v.Epoch == nil {
		return out, ErrNativeEpochUnknown
	}
	if v.Epoch.BootID == p.CurrentBootID {
		return out, wgepoch.ErrInvalid
	}
	if v.State != "bound" || v.Epoch.EpochID != p.OldEpochID || v.Digest != p.ExpectedDigest {
		return out, ErrConflict
	}
	out = NativeRecoveryRecord{p.RecoveryID, p.InterfaceID, p.OldEpochID, p.CurrentBootID, p.ExpectedDigest, len(v.Resources)}
	if _, err = tx.ExecContext(c, `INSERT INTO native_epoch_losses(recovery_id,interface_id,epoch_id,current_boot_id,snapshot_digest,resource_count) VALUES(?,?,?,?,?,?)`, p.RecoveryID, p.InterfaceID, p.OldEpochID, p.CurrentBootID, p.ExpectedDigest[:], len(v.Resources)); err != nil {
		return out, err
	}
	for _, r := range v.Resources {
		e := wgepoch.EpochLoss{Version: 1, RecoveryID: p.RecoveryID, OldEpoch: *v.Epoch, CurrentBootID: p.CurrentBootID, Tail: "unknown", Resource: r}
		raw, digest, er := wgepoch.CanonicalLoss(e)
		if er != nil {
			return out, ErrConflict
		}
		if _, err = tx.ExecContext(c, `INSERT INTO native_epoch_loss_evidence(digest,recovery_id,resource_id,generation,command_id,canonical_evidence) VALUES(?,?,?,?,?,?)`, digest[:], p.RecoveryID, r.ResourceID, r.Generation, r.Command.ID, raw); err != nil {
			return out, err
		}
	}
	result, err := tx.ExecContext(c, `UPDATE peer_bindings SET state='retired' WHERE interface_id=? AND state IN('reserved','active')`, p.InterfaceID)
	if err != nil {
		return out, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != int64(len(v.Resources)) {
		return out, ErrConflict
	}
	return out, tx.Commit()
}

func (s *Store) ReadNativeRecovery(ctx context.Context, iface string) (out NativeRecoverySnapshot, err error) {
	defer func() {
		if err != nil {
			out = NativeRecoverySnapshot{}
			err = nativeEpochError(ctx, err)
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(iface) {
		return out, wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return out, err
	}
	c, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	tx, err := s.db.BeginTx(c, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	out, err = s.nativeRecoveryTx(c, tx, iface)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func (s *Store) nativeRecoveryTx(ctx context.Context, tx *sql.Tx, iface string) (NativeRecoverySnapshot, error) {
	e, state, err := readNativeEpoch(ctx, tx, s.nodeID, iface)
	if err != nil {
		return NativeRecoverySnapshot{}, err
	}
	resources, err := s.nativeResourcesTx(ctx, tx, iface, e, state)
	if err != nil {
		return NativeRecoverySnapshot{}, err
	}
	view := struct {
		NodeID, InterfaceID, State string
		Epoch                      *wgepoch.NativeEpoch
		ResourceCount              int
	}{s.nodeID, iface, state, e, len(resources)}
	raw, err := json.Marshal(view)
	if err != nil {
		return NativeRecoverySnapshot{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("apadana.wireguard.native-recovery-snapshot.v1\x00"))
	_, _ = h.Write(raw)

	for _, r := range resources {
		item, err := wgepoch.CanonicalResource(s.nodeID, r)
		if err != nil {
			return NativeRecoverySnapshot{}, ErrConflict
		}
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(item)))
		_, _ = h.Write(length[:])
		_, _ = h.Write(item)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return NativeRecoverySnapshot{Epoch: e, State: state, Resources: resources, Digest: sum}, nil
}

func (s *Store) ObservedPeerRetired(ctx context.Context, iface string, key [32]byte) (retired bool, err error) {
	if s == nil || ctx == nil || !command.ValidID(iface) || key == ([32]byte{}) {
		return false, wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return false, nativeEpochError(ctx, err)
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(c, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, nativeEpochError(ctx, err)
	}
	defer tx.Rollback()
	var retiredRow, liveRow int
	err = tx.QueryRowContext(c, `SELECT
 EXISTS(SELECT 1 FROM peer_bindings WHERE interface_id=? AND public_key=? AND state='retired'),
 EXISTS(SELECT 1 FROM peer_bindings WHERE interface_id=? AND public_key=? AND state<>'retired')`, iface, key[:], iface, key[:]).Scan(&retiredRow, &liveRow)
	if err != nil {
		return false, nativeEpochError(ctx, err)
	}
	if err = tx.Commit(); err != nil {
		return false, nativeEpochError(ctx, err)
	}
	return retiredRow == 1 && liveRow == 0, nil
}

func (s *Store) PeerKeyRetiredBy(ctx context.Context, iface string, key [32]byte, resource string, generation int64) (owned bool, err error) {
	if s == nil || ctx == nil || !command.ValidID(iface) || !command.ValidID(resource) || key == ([32]byte{}) || generation < 1 {
		return false, wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return false, nativeEpochError(ctx, err)
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var mine, other int
	err = s.db.QueryRowContext(c, `SELECT
 EXISTS(SELECT 1 FROM peer_bindings WHERE interface_id=? AND public_key=? AND resource_id=? AND state='retired' AND generation<?),
 EXISTS(SELECT 1 FROM peer_bindings WHERE interface_id=? AND public_key=? AND resource_id<>?)`, iface, key[:], resource, generation, iface, key[:], resource).Scan(&mine, &other)
	if err != nil {
		return false, nativeEpochError(ctx, err)
	}
	return mine == 1 && other == 0, nil
}
