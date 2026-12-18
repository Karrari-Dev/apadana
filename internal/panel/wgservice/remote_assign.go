package wgservice

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

func credentialNode(ctx context.Context, tx pgx.Tx, ids []string) (string, error) {
	if len(ids) < 1 {
		return "", nil
	}
	for _, id := range ids {
		if !command.ValidID(id) {
			return "", ErrUnsupportedPolicy
		}
	}
	var panel string
	if err := tx.QueryRow(ctx, `SELECT node_id::text FROM user_locations WHERE id=1 AND is_main`).Scan(&panel); err != nil {
		return "", err
	}
	if !command.ValidID(panel) {
		return "", ErrStorage
	}
	return panel, nil
}

func (s *Service) wireShare(node string, nodes []string, total int) int {
	if _, ok := s.interfaces[node]; !ok || total < 1 || !contains(nodes, node) {
		return 0
	}
	return total
}

func assignmentNodes(ctx context.Context, tx pgx.Tx, resource string) (map[int64]struct{}, error) {
	rows, err := tx.Query(ctx, `SELECT a.node_id FROM remote_assignments a JOIN user_accounts u ON u.id=a.user_id WHERE u.resource_id=$1`, resource)
	if err != nil {
		return nil, err
	}
	out := map[int64]struct{}{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		out[id] = struct{}{}
	}
	err = rows.Err()
	rows.Close()
	return out, err
}

func (s *Service) syncRemoteAssignments(ctx context.Context, tx pgx.Tx, resource string) error {
	if !command.ValidID(resource) {
		return ErrInvalid
	}
	before, err := assignmentNodes(ctx, tx, resource)
	if err != nil {
		return err
	}
	oldNames := map[int64]string{}
	nameRows, err := tx.Query(ctx, `SELECT a.node_id, a.username FROM remote_assignments a JOIN user_accounts u ON u.id=a.user_id WHERE u.resource_id=$1`, resource)
	if err != nil {
		return err
	}
	for nameRows.Next() {
		var id int64
		var name string
		if err = nameRows.Scan(&id, &name); err != nil {
			nameRows.Close()
			return err
		}
		oldNames[id] = name
	}
	nameRows.Close()
	if err = nameRows.Err(); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `
DELETE FROM remote_assignments a
USING user_accounts u
WHERE a.user_id=u.id AND u.resource_id=$1
AND NOT EXISTS (
  SELECT 1 FROM user_assignments g
  JOIN user_locations l ON l.node_id=g.node_id
  WHERE g.resource_id=u.resource_id AND g.desired AND l.id=a.node_id
)`, resource); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `
INSERT INTO remote_assignments(node_id, user_id, username)
SELECT n.id, u.id, u.username
FROM user_accounts u
JOIN user_assignments g ON g.resource_id=u.resource_id AND g.desired
JOIN user_locations l ON l.node_id=g.node_id
JOIN remote_nodes n ON n.id=l.id
WHERE u.resource_id=$1 AND NOT u.deleted
ON CONFLICT (node_id, user_id) DO UPDATE SET username=EXCLUDED.username`, resource); err != nil {
		return err
	}
	after, err := assignmentNodes(ctx, tx, resource)
	if err != nil {
		return err
	}
	removed := map[int64]struct{}{}
	for id := range before {
		if _, ok := after[id]; !ok {
			removed[id] = struct{}{}
		}
	}
	for id := range after {
		before[id] = struct{}{}
	}
	revisions := make(map[int64]int64, len(after))
	for _, id := range orderedAssignmentNodeIDs(before) {
		var revision int64
		err = tx.QueryRow(ctx, `UPDATE remote_nodes SET desired_revision=desired_revision+1, sync_error=NULL, updated_at=clock_timestamp() WHERE id=$1 RETURNING desired_revision`, id).Scan(&revision)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE remote_assignments a SET revision=$2 FROM user_accounts u WHERE a.node_id=$1 AND a.user_id=u.id AND u.resource_id=$3`, id, revision, resource); err != nil {
			return err
		}
		revisions[id] = revision
	}
	if err = moveRemoteUsage(ctx, tx, resource, oldNames); err != nil {
		return err
	}
	return s.queueAssignmentCommands(ctx, tx, resource, removed, after, oldNames, revisions)
}

func orderedAssignmentNodeIDs(nodes map[int64]struct{}) []int64 {
	return slices.Sorted(maps.Keys(nodes))
}

func moveRemoteUsage(ctx context.Context, tx pgx.Tx, resource string, oldNames map[int64]string) error {
	var current string
	err := tx.QueryRow(ctx, `SELECT username FROM user_accounts WHERE resource_id=$1 AND NOT deleted`, resource).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `DELETE FROM remote_usage_baselines WHERE user_id=$1::uuid`, resource)
		return err
	}
	if err != nil {
		return err
	}
	for nodeID, old := range oldNames {
		if old == "" || old == current {
			continue
		}
		if _, err = tx.Exec(ctx, `INSERT INTO remote_usage(node_id, username, upload_bytes, download_bytes, upload_mark, download_mark)
SELECT node_id, $3, upload_bytes, download_bytes, upload_mark, download_mark FROM remote_usage WHERE node_id=$1 AND username=$2
ON CONFLICT (node_id, username) DO UPDATE SET upload_bytes=remote_usage.upload_bytes+EXCLUDED.upload_bytes, download_bytes=remote_usage.download_bytes+EXCLUDED.download_bytes, upload_mark=remote_usage.upload_mark+EXCLUDED.upload_mark, download_mark=remote_usage.download_mark+EXCLUDED.download_mark`, nodeID, old, current); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `DELETE FROM remote_usage WHERE node_id=$1 AND username=$2`, nodeID, old); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) queueAssignmentCommands(ctx context.Context, tx pgx.Tx, resource string, before, after map[int64]struct{}, oldNames map[int64]string, revisions map[int64]int64) error {
	var username string
	var raw []byte
	var active, deleted bool
	err := tx.QueryRow(ctx, `SELECT username, active, deleted, policy FROM user_accounts WHERE resource_id=$1`, resource).Scan(&username, &active, &deleted, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		username = ""
		err = nil
	}
	if err != nil {
		return err
	}
	if deleted {
		active = false
	}
	for id := range before {
		if _, ok := after[id]; ok {
			continue
		}
		if username == "" {
			continue
		}
		if err = queueCommand(ctx, tx, id, "drop", map[string]string{"username": username, "resource_id": resource}); err != nil {
			return err
		}
	}
	if username == "" || deleted {
		return nil
	}
	var policy users.Policy
	if len(raw) > 0 && json.Unmarshal(raw, &policy) != nil {
		return ErrStorage
	}
	for id := range after {
		var nodeUUID string
		var protocols []string
		if err = tx.QueryRow(ctx, `SELECT l.node_id::text, n.protocols FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE n.id=$1`, id).Scan(&nodeUUID, &protocols); err != nil {
			return err
		}
		installed := map[string]bool{}
		for _, protocol := range protocols {
			installed[protocol] = true
		}
		account, err := s.desiredAccount(ctx, tx, id, nodeUUID, username, resource, active, policy, installed, true)
		if err != nil {
			return err
		}
		account.AssignmentRevision = revisions[id]
		if err = queueCommand(ctx, tx, id, "account", account); err != nil {
			return err
		}
		if old := oldNames[id]; old != "" && old != username {
			if err = queueCommand(ctx, tx, id, "drop", map[string]string{"username": old, "resource_id": resource}); err != nil {
				return err
			}
		}
	}
	return nil
}

func queueCommand(ctx context.Context, tx pgx.Tx, nodeID int64, kind string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 65536 {
		return ErrInvalid
	}
	_, err = tx.Exec(ctx, `INSERT INTO node_commands(node_id, kind, payload) VALUES($1,$2,$3::jsonb)`, nodeID, kind, string(body))
	return err
}
