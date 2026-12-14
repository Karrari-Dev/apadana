package journal

import (
	"context"
	"database/sql"
	"time"
)

const compactionSchemaSQL = `
CREATE TABLE IF NOT EXISTS journal_compaction(singleton INTEGER PRIMARY KEY CHECK(singleton=1)) STRICT;
DROP TRIGGER IF EXISTS policy_command_no_delete;
CREATE TRIGGER policy_command_no_delete BEFORE DELETE ON wireguard_policy_commands
WHEN NOT EXISTS(SELECT 1 FROM journal_compaction)
BEGIN SELECT RAISE(ABORT,'journal policy command cannot be deleted'); END;
DROP TRIGGER IF EXISTS native_epoch_peer_no_delete;
CREATE TRIGGER native_epoch_peer_no_delete BEFORE DELETE ON native_epoch_peers
WHEN NOT EXISTS(SELECT 1 FROM journal_compaction)
BEGIN SELECT RAISE(ABORT,'native peer epoch retained'); END;
`

const compactCommandsSQL = `SELECT i.command_id FROM inbox i
JOIN resource_highwater h ON h.resource_id=i.resource_id
WHERE h.command_id<>i.command_id
AND (h.generation>i.generation OR (h.generation=i.generation AND h.revision>i.revision))
AND (i.state='superseded' OR (i.state='completed' AND i.completed_at<?))
AND NOT EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.command_id=i.command_id)
AND NOT EXISTS(SELECT 1 FROM wireguard_policy_commands w WHERE w.command_id=i.command_id AND (
  EXISTS(SELECT 1 FROM first_use_evidence f WHERE f.command_id=w.command_id)
  OR w.command_revision=(SELECT MAX(n.command_revision) FROM wireguard_policy_commands n WHERE n.resource_id=w.resource_id AND n.generation=w.generation)
  OR w.command_revision=(SELECT MAX(n.command_revision) FROM wireguard_policy_commands n WHERE n.lifetime=w.lifetime)))
ORDER BY i.completed_at, i.command_id LIMIT ?`

const compactPeersSQL = `SELECT p.resource_id, p.generation FROM peer_bindings p
WHERE p.state='retired'
AND p.generation<(SELECT MAX(n.generation) FROM peer_bindings n WHERE n.resource_id=p.resource_id)
AND NOT EXISTS(SELECT 1 FROM peer_command_bindings m WHERE m.resource_id=p.resource_id AND m.generation=p.generation)
AND NOT EXISTS(SELECT 1 FROM wireguard_policy_commands w WHERE w.resource_id=p.resource_id AND w.generation=p.generation)
AND NOT EXISTS(SELECT 1 FROM native_epoch_loss_evidence e WHERE e.resource_id=p.resource_id AND e.generation=p.generation)
AND NOT EXISTS(SELECT 1 FROM counter_spool c WHERE c.resource_id=p.resource_id AND c.generation=p.generation AND (c.latest_terminal=0 OR c.ready_order>0))
ORDER BY p.resource_id, p.generation LIMIT ?`

func (s *Store) Compact(ctx context.Context, before time.Time, batch int) (int, error) {
	if s == nil || ctx == nil || batch < 1 {
		return 0, ErrClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	ids, err := compactRows(ctx, tx, compactCommandsSQL, 1, before.UTC().UnixMicro(), batch)
	if err != nil {
		return 0, err
	}
	peers, err := compactRows(ctx, tx, compactPeersSQL, 2, batch)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 && len(peers) == 0 {
		return 0, nil
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO journal_compaction VALUES(1)`); err != nil {
		return 0, err
	}
	for _, row := range ids {
		for _, statement := range []string{
			`DELETE FROM wireguard_policy_commands WHERE command_id=?`,
			`DELETE FROM peer_command_bindings WHERE command_id=?`,
			`DELETE FROM counter_command_bindings WHERE command_id=?`,
			`DELETE FROM inbox WHERE command_id=?`,
		} {
			if _, err = tx.ExecContext(ctx, statement, row[0]); err != nil {
				return 0, err
			}
		}
	}
	for _, row := range peers {
		for _, statement := range []string{
			`DELETE FROM native_epoch_peers WHERE resource_id=? AND generation=?`,
			`DELETE FROM peer_bindings WHERE resource_id=? AND generation=?`,
		} {
			if _, err = tx.ExecContext(ctx, statement, row[0], row[1]); err != nil {
				return 0, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM journal_compaction`); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return len(ids) + len(peers), nil
}

func compactRows(ctx context.Context, tx *sql.Tx, query string, width int, args ...any) ([][2]any, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]any
	for rows.Next() {
		var row [2]any
		var id string
		var generation int64
		if width == 1 {
			err = rows.Scan(&id)
			row[0] = id
		} else {
			err = rows.Scan(&id, &generation)
			row[0], row[1] = id, generation
		}
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
