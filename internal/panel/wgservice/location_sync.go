package wgservice

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func (s *Service) LocationSync(ctx context.Context, hash [32]byte, ids []int64) (map[int64]string, error) {
	out := map[int64]string{}
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > 200 {
		return nil, ErrInvalid
	}
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		if actor.Role == "reseller" {
			var count int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM user_accounts WHERE owner_id=$1 AND id=ANY($2::bigint[])`, actor.ID, ids).Scan(&count); err != nil {
				return err
			}
			if count != len(ids) {
				return ErrNotFound
			}
		}
		rows, err := tx.Query(ctx, `SELECT a.user_id,
 bool_or(n.sync_error IS NOT NULL AND a.revision > n.applied_revision),
 bool_or(n.sync_error IS NULL AND a.revision > n.applied_revision AND n.status<>'offline'),
 bool_or(n.sync_error IS NULL AND a.revision > n.applied_revision AND n.status='offline')
FROM remote_assignments a JOIN remote_nodes n ON n.id=a.node_id
WHERE a.user_id=ANY($1::bigint[]) GROUP BY a.user_id`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var fault, waiting, offline bool
			if err = rows.Scan(&id, &fault, &waiting, &offline); err != nil {
				return err
			}
			switch {
			case fault:
				out[id] = "fault"
			case waiting:
				out[id] = "wait"
			case offline:
				out[id] = "offline"
			default:
				out[id] = "done"
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	return out, nil
}
