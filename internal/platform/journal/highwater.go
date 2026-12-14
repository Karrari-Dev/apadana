package journal

import (
	"context"
	"database/sql"

	"apadana.local/apadana/internal/domain/command"
)

type Highwater struct {
	ResourceID     string `json:"resource"`
	CommandID      string `json:"command"`
	Generation     int64  `json:"generation"`
	Revision       int64  `json:"revision"`
	PolicyRevision int64  `json:"policy_revision"`
}

func (s *Store) WireGuardHighwaters(ctx context.Context) (out []Highwater, err error) {
	defer func() {
		if err != nil {
			out = nil
			err = policyError(ctx, err)
		}
	}()
	if s == nil || ctx == nil {
		return nil, ErrClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return nil, err
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, `SELECT h.resource_id,h.command_id,h.generation,h.revision,COALESCE((SELECT MAX(w.policy_revision) FROM wireguard_policy_commands w WHERE w.resource_id=h.resource_id AND w.generation=h.generation),0) FROM resource_highwater h WHERE EXISTS(SELECT 1 FROM peer_bindings p WHERE p.resource_id=h.resource_id) ORDER BY h.resource_id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var v Highwater
		if e = rows.Scan(&v.ResourceID, &v.CommandID, &v.Generation, &v.Revision, &v.PolicyRevision); e != nil {
			return nil, e
		}
		if !command.ValidID(v.ResourceID) || !command.ValidID(v.CommandID) || v.Generation < 1 || v.Revision < 1 || v.PolicyRevision < 0 {
			return nil, ErrConflict
		}
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return out, tx.Commit()
}
