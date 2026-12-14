package wgservice

import (
	"context"
)

type NodeTraffic struct {
	NodeID int64
	Up     int64
	Down   int64
}

func (s *Service) NodeTraffic(ctx context.Context, hash [32]byte) ([]NodeTraffic, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	actor, err := s.Actor(ctx, hash)
	if err != nil {
		return nil, err
	}
	if actor.Role != "admin" {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT id, up, down FROM (
 SELECT loc.id, COALESCE(SUM(ut.upload_bytes),0)::bigint AS up, COALESCE(SUM(ut.download_bytes),0)::bigint AS down
 FROM user_locations loc
 LEFT JOIN accounting_user_totals ut ON loc.is_main
 WHERE loc.is_main
 GROUP BY loc.id
 UNION ALL
 SELECT r.node_id, COALESCE(SUM(r.upload_bytes),0)::bigint, COALESCE(SUM(r.download_bytes),0)::bigint
 FROM remote_usage r
 GROUP BY r.node_id
) totals`)
	if err != nil {
		return nil, ErrStorage
	}
	defer rows.Close()
	out := []NodeTraffic{}
	for rows.Next() {
		var item NodeTraffic
		if err = rows.Scan(&item.NodeID, &item.Up, &item.Down); err != nil {
			return nil, ErrStorage
		}
		if item.Up < 0 || item.Down < 0 {
			return nil, ErrStorage
		}
		out = append(out, item)
	}
	if err = rows.Err(); err != nil {
		return nil, ErrStorage
	}
	return out, nil
}
