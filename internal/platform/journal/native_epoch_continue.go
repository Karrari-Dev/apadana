package journal

import (
	"context"
	"encoding/json"
	"time"

	"apadana.local/apadana/internal/domain/wgepoch"
)

type ContinuedCounter struct {
	PublicKey                  [32]byte
	Lifetime                   string
	UploadBytes, DownloadBytes int64
}

func (s *Store) ContinueNativeEpoch(ctx context.Context, e wgepoch.NativeEpoch) (out []ContinuedCounter, err error) {
	defer func() { err = nativeEpochError(ctx, err) }()
	if s == nil || ctx == nil || !e.Valid() {
		return nil, wgepoch.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return nil, err
	}
	if e.NodeID != s.nodeID {
		return nil, ErrWrongNode
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	old, state, err := readNativeEpoch(c, tx, s.nodeID, e.InterfaceID)
	if err != nil {
		return nil, err
	}
	if old == nil || state != "bound" || old.BootID == e.BootID || old.EpochID == e.EpochID || old.InterfaceIdentity != e.InterfaceIdentity {
		return nil, ErrConflict
	}
	rows, err := tx.QueryContext(c, `SELECT p.public_key,c.lifetime,c.latest_up,c.latest_down FROM peer_bindings p
 JOIN counter_spool c ON c.resource_id=p.resource_id AND c.generation=p.generation AND c.latest_terminal=0
 WHERE p.interface_id=? AND p.state='active' ORDER BY p.resource_id LIMIT 65535`, e.InterfaceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var key []byte
		var v ContinuedCounter
		if err = rows.Scan(&key, &v.Lifetime, &v.UploadBytes, &v.DownloadBytes); err != nil {
			rows.Close()
			return nil, err
		}
		if len(key) != 32 || v.UploadBytes < 0 || v.DownloadBytes < 0 {
			rows.Close()
			return nil, ErrConflict
		}
		copy(v.PublicKey[:], key)
		out = append(out, v)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	raw, _ := json.Marshal(e)
	if _, err = tx.ExecContext(c, `INSERT INTO native_epochs(epoch_id,interface_id,canonical_epoch) VALUES(?,?,?)`, e.EpochID, e.InterfaceID, raw); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(c, `UPDATE native_epoch_current SET epoch_id=? WHERE interface_id=? AND epoch_id=?`, e.EpochID, e.InterfaceID, old.EpochID); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}
