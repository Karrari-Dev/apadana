package wgservice

import (
	"context"
	"sort"

	"apadana.local/apadana/internal/domain/command"
	"github.com/jackc/pgx/v5"
)

func (s *Service) PublicNodeIDs(ctx context.Context, hash [32]byte, nodes []string) (map[string]int64, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	if len(nodes) > 10000 {
		return nil, ErrInvalid
	}
	set := make(map[string]bool, len(nodes))
	for _, id := range nodes {
		if !command.ValidID(id) {
			return nil, ErrInvalid
		}
		set[id] = true
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make(map[string]int64, len(ids))
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := s.actorTx(ctx, tx, hash); err != nil {
			return err
		}
		if len(ids) == 0 {
			return ctx.Err()
		}
		rows, err := tx.Query(ctx, `SELECT node_id::text,id FROM user_locations WHERE node_id=ANY($1::uuid[]) ORDER BY node_id`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var node string
			var id int64
			if err := rows.Scan(&node, &id); err != nil {
				return err
			}
			if !set[node] || !publicID(id) || out[node] != 0 {
				return ErrStorage
			}
			out[node] = id
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out) != len(ids) {
			return ErrNotFound
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	return out, nil
}
