package nodesvc

import "context"

type usageRow struct {
	live                       string
	found                      bool
	up, down, markUp, markDown int64
	owner, protocolEpoch       string
}

func (r usageRow) unchangedBy(owner string, rawUp, rawDown int64) bool {
	if !r.found || (owner != "" && owner != r.owner) {
		return false
	}
	up, markUp, upDelta := foldRemoteCounter(r.up, r.markUp, rawUp)
	down, markDown, downDelta := foldRemoteCounter(r.down, r.markDown, rawDown)
	return upDelta == 0 && downDelta == 0 && up == r.up && markUp == r.markUp && down == r.down && markDown == r.markDown
}

func (r usageRow) unchangedByEpoch(owner, epoch string, rawUp, rawDown int64) bool {
	if epoch == "" {
		return r.unchangedBy(owner, rawUp, rawDown)
	}
	return r.found && (owner == "" || owner == r.owner) && epoch == r.protocolEpoch &&
		rawUp <= r.markUp && rawDown <= r.markDown
}

func (s *Service) usageRows(ctx context.Context, nodeID int64, upload map[string][2]int64) (map[string]usageRow, error) {
	names := make([]string, 0, len(upload))
	for name := range upload {
		if name != "" && len(name) <= 96 {
			names = append(names, name)
		}
	}
	out := make(map[string]usageRow, len(names))
	if len(names) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT q.name, COALESCE((SELECT resource_id::text FROM user_accounts WHERE username=q.name AND NOT deleted LIMIT 1),''), r.username IS NOT NULL, COALESCE(r.upload_bytes,0), COALESCE(r.download_bytes,0), COALESCE(r.upload_mark,0), COALESCE(r.download_mark,0), COALESCE(r.owner_id::text,''), COALESCE(r.protocol_epoch,'')
FROM unnest($2::text[]) AS q(name)
LEFT JOIN remote_usage r ON r.node_id=$1 AND r.username=q.name`, nodeID, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var row usageRow
		if err = rows.Scan(&name, &row.live, &row.found, &row.up, &row.down, &row.markUp, &row.markDown, &row.owner, &row.protocolEpoch); err != nil {
			return nil, err
		}
		out[name] = row
	}
	return out, rows.Err()
}
