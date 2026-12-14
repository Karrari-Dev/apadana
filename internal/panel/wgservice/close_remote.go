package wgservice

import (
	"context"
	"encoding/json"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
)

func (s *Service) CloseRemoteUsers(ctx context.Context, nodeID int64, names []string) {
	if s == nil || s.pool == nil || nodeID < 2 {
		return
	}
	valid := make([]string, 0, len(names))
	for _, name := range names {
		if command.ValidLoginName(name) {
			valid = append(valid, name)
		}
	}
	if len(valid) == 0 {
		return
	}
	for _, name := range s.remoteClosing(ctx, nodeID, valid) {
		s.CloseRemote(ctx, nodeID, name)
	}
}

func (s *Service) remoteClosing(ctx context.Context, nodeID int64, names []string) []string {
	rows, err := s.pool.Query(ctx, `SELECT u.username, u.resource_id::text, u.policy
FROM remote_nodes n
JOIN user_locations l ON l.id=n.id
JOIN remote_assignments a ON a.node_id=n.id
JOIN user_accounts u ON u.id=a.user_id AND NOT u.deleted AND u.username = ANY($2::text[])
WHERE n.id=$1`, nodeID, names)
	if err != nil {
		return names
	}
	type candidate struct {
		name, resource string
		raw            []byte
	}
	var found []candidate
	seen := map[string]int{}
	for rows.Next() {
		var item candidate
		if err = rows.Scan(&item.name, &item.resource, &item.raw); err != nil {
			rows.Close()
			return names
		}
		item.raw = append([]byte(nil), item.raw...)
		found = append(found, item)
		seen[item.name]++
	}
	rows.Close()
	if rows.Err() != nil {
		return names
	}
	ids := make([]string, 0, len(found))
	for _, item := range found {
		ids = append(ids, item.resource)
	}
	access, err := accessRows(ctx, s.pool, ids)
	if err != nil {
		return names
	}
	var out []string
	added := map[string]bool{}
	for _, item := range found {
		if added[item.name] {
			continue
		}
		if seen[item.name] > 1 {
			added[item.name] = true
			out = append(out, item.name)
			continue
		}
		var policy users.Policy
		if json.Unmarshal(item.raw, &policy) != nil {
			continue
		}
		view, err := s.accessFrom(item.resource, policy, access[item.resource])
		if err != nil || view.Quota || view.Expired {
			added[item.name] = true
			out = append(out, item.name)
		}
	}
	return out
}
