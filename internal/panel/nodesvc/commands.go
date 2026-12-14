package nodesvc

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

type LiveSession struct {
	Protocol   string `json:"protocol"`
	SessionID  string `json:"session_id"`
	Username   string `json:"username"`
	ResourceID string `json:"resource_id,omitempty"`
	ClientIP   string `json:"client_ip"`
	Connected  int64  `json:"connected_unix"`
	RX         int64  `json:"rx_bytes"`
	TX         int64  `json:"tx_bytes"`
}

type UnitStatus struct {
	ID     string `json:"id"`
	Unit   string `json:"unit"`
	Status string `json:"status"`
}

type Command struct {
	ID      int64
	Kind    string
	Payload json.RawMessage
}

const CommandPage = 256

var CloseRemote func(context.Context, int64, []string)

func unitsThatShouldRun(items []UnitStatus, protocols []string) []UnitStatus {
	want := map[string]bool{}
	for _, name := range protocols {
		want[strings.TrimSpace(name)] = true
	}
	if want["l2tp"] {
		want["ipsec"] = true
	}
	out := make([]UnitStatus, 0, len(items))
	for _, item := range items {
		id := strings.TrimSpace(item.ID)
		if id == "l2tp_strongswan" {
			id = "ipsec"
		}
		if id == "" {
			id = protocolOfUnit(item.Unit)
		}
		if want[id] {
			out = append(out, item)
		}
	}
	return out
}

func protocolOfUnit(unit string) string {
	switch {
	case strings.Contains(unit, "openvpn"):
		return "openvpn"
	case strings.Contains(unit, "wg"):
		return "wireguard"
	case strings.Contains(unit, "ocserv"):
		return "anyconnect"
	case strings.Contains(unit, "ipsec"), strings.Contains(unit, "charon"):
		return "ipsec"
	case strings.Contains(unit, "l2tp"):
		return "l2tp"
	default:
		return ""
	}
}

func failingUnits(items []UnitStatus) []string {
	out := []string{}
	for _, item := range items {
		if item.Status == "active" {
			continue
		}
		name := strings.TrimSpace(item.Unit)
		if name == "" {
			name = strings.TrimSpace(item.ID)
		}
		if name == "" {
			continue
		}
		state := item.Status
		if state == "" {
			state = "unknown"
		}
		out = append(out, name+" ("+state+")")
	}
	return out
}

var quietConfirm struct {
	sync.Mutex
	pending map[int64]bool
}

func deferQuietAlert(id int64) {
	quietConfirm.Lock()
	if quietConfirm.pending == nil {
		quietConfirm.pending = map[int64]bool{}
	}
	quietConfirm.pending[id] = true
	quietConfirm.Unlock()
}

func takeQuietAlert(id int64) bool {
	quietConfirm.Lock()
	defer quietConfirm.Unlock()
	if quietConfirm.pending == nil || !quietConfirm.pending[id] {
		return false
	}
	delete(quietConfirm.pending, id)
	return true
}

func reportUnits(raw json.RawMessage) []UnitStatus {
	var stored struct {
		Services []UnitStatus `json:"services"`
	}
	if json.Unmarshal(raw, &stored) != nil {
		return nil
	}
	return stored.Services
}

func (s *Service) Enqueue(ctx context.Context, nodeID int64, kind string, payload []byte) error {
	if nodeID < 2 || len(payload) == 0 || len(payload) > 65536 {
		return ErrInvalid
	}
	switch kind {
	case "disconnect", "account", "drop", "restart", "listen", "psk", "rekey":
	default:
		return ErrInvalid
	}
	if kind == "psk" {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(74021, $1::integer)`, int32(nodeID)); err != nil {
				return err
			}
			if payloadRotation(payload) == "" {
				var kept int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM node_commands WHERE node_id=$1 AND kind='psk' AND acked_at IS NULL AND COALESCE(payload->>'rotation_id','') <> ''`, nodeID).Scan(&kept); err != nil {
					return err
				}
				if kept > 0 {
					return nil
				}
			}
			if _, err := tx.Exec(ctx, `DELETE FROM node_commands WHERE node_id=$1 AND kind='psk' AND acked_at IS NULL`, nodeID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO node_commands(node_id, kind, payload) VALUES($1,$2,$3::jsonb)`, nodeID, kind, string(payload))
			return err
		})
		if err != nil {
			return ErrStorage
		}
		return nil
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO node_commands(node_id, kind, payload) VALUES($1,$2,$3::jsonb)`, nodeID, kind, string(payload))
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) Commands(ctx context.Context, credential string) ([]Command, error) {
	if len(credential) != 64 {
		return nil, ErrInvalid
	}
	sum := HashSecret(credential)
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.kind, c.payload
FROM node_commands c
JOIN remote_nodes n ON n.id=c.node_id
WHERE n.credential_hash=$1 AND c.acked_at IS NULL
ORDER BY c.id
LIMIT $2`, sum[:], CommandPage)
	if err != nil {
		return nil, ErrStorage
	}
	defer rows.Close()
	out := []Command{}
	for rows.Next() {
		var item Command
		if err = rows.Scan(&item.ID, &item.Kind, &item.Payload); err != nil {
			return nil, ErrStorage
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

const commandPoll = 250 * time.Millisecond

func (s *Service) WaitCommands(ctx context.Context, credential string, wait time.Duration) ([]Command, error) {
	deadline := time.Now().Add(min(wait, 2*time.Second))
	for {
		rows, err := s.Commands(ctx, credential)
		if err != nil || len(rows) > 0 || !time.Now().Add(commandPoll).Before(deadline) {
			return rows, err
		}
		timer := time.NewTimer(commandPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return rows, nil
		case <-timer.C:
		}
	}
}

var OnCommandAck func(nodeID int64, kind, rotation, note string)

type CommandFailure struct {
	ID       int64
	Error    string
	Rotation string
}

var OnCommandFail func(nodeID int64, kind, rotation, reason string)

func (s *Service) FailCommands(ctx context.Context, credential string, items []CommandFailure) error {
	if len(credential) != 64 || len(items) == 0 || len(items) > CommandPage {
		return ErrInvalid
	}
	ids := make([]int64, 0, len(items))
	byID := map[int64]CommandFailure{}
	for _, item := range items {
		if item.ID <= 0 {
			return ErrInvalid
		}
		ids = append(ids, item.ID)
		byID[item.ID] = item
	}
	sum := HashSecret(credential)
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.node_id, c.kind, c.payload FROM node_commands c
JOIN remote_nodes n ON n.id=c.node_id
WHERE n.credential_hash=$1 AND c.id=ANY($2::bigint[]) AND c.acked_at IS NULL`, sum[:], ids)
	if err != nil {
		return ErrStorage
	}
	type failed struct {
		nodeID   int64
		kind     string
		rotation string
		reason   string
	}
	var out []failed
	for rows.Next() {
		var id, nodeID int64
		var kind string
		var payload []byte
		if err = rows.Scan(&id, &nodeID, &kind, &payload); err != nil {
			rows.Close()
			return ErrStorage
		}
		var body struct {
			Rotation string `json:"rotation_id"`
		}
		_ = json.Unmarshal(payload, &body)
		item := byID[id]
		rotation := strings.TrimSpace(item.Rotation)
		if rotation == "" {
			rotation = body.Rotation
		}
		reason := strings.TrimSpace(item.Error)
		if reason == "" {
			reason = "node command failed"
		}
		if len(reason) > 200 {
			reason = reason[:200]
		}
		out = append(out, failed{nodeID: nodeID, kind: kind, rotation: rotation, reason: reason})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return ErrStorage
	}
	_, err = s.pool.Exec(ctx, `UPDATE node_commands c SET acked_at=clock_timestamp()
FROM remote_nodes n
WHERE n.id=c.node_id AND n.credential_hash=$1 AND c.id=ANY($2::bigint[]) AND c.acked_at IS NULL`, sum[:], ids)
	if err != nil {
		return ErrStorage
	}
	if OnCommandFail != nil {
		for _, item := range out {
			OnCommandFail(item.nodeID, item.kind, item.rotation, item.reason)
		}
	}
	return nil
}

func payloadRotation(payload []byte) string {
	var body struct {
		Rotation string `json:"rotation_id"`
	}
	_ = json.Unmarshal(payload, &body)
	return strings.TrimSpace(body.Rotation)
}

func (s *Service) AckCommands(ctx context.Context, credential string, ids []int64, notes map[int64]string) error {
	if len(credential) != 64 || len(ids) == 0 || len(ids) > CommandPage {
		return ErrInvalid
	}
	sum := HashSecret(credential)
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.node_id, c.kind, c.payload FROM node_commands c
JOIN remote_nodes n ON n.id=c.node_id
WHERE n.credential_hash=$1 AND c.id=ANY($2::bigint[]) AND c.acked_at IS NULL`, sum[:], ids)
	if err != nil {
		return ErrStorage
	}
	type ack struct {
		nodeID   int64
		kind     string
		rotation string
		note     string
	}
	var acked []ack
	for rows.Next() {
		var item ack
		var commandID int64
		var payload []byte
		if err = rows.Scan(&commandID, &item.nodeID, &item.kind, &payload); err != nil {
			rows.Close()
			return ErrStorage
		}
		item.rotation = payloadRotation(payload)
		if notes != nil {
			item.note = strings.TrimSpace(notes[commandID])
		}
		acked = append(acked, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return ErrStorage
	}
	_, err = s.pool.Exec(ctx, `UPDATE node_commands c SET acked_at=clock_timestamp()
FROM remote_nodes n
WHERE n.id=c.node_id AND n.credential_hash=$1 AND c.id=ANY($2::bigint[]) AND c.acked_at IS NULL`, sum[:], ids)
	if err != nil {
		return ErrStorage
	}
	if OnCommandAck != nil {
		for _, item := range acked {
			OnCommandAck(item.nodeID, item.kind, item.rotation, item.note)
		}
	}
	return nil
}

func liveSeenAt(ctx context.Context, tx pgx.Tx, nodeID int64) (map[string]time.Time, error) {
	rows, err := tx.Query(ctx, `SELECT protocol, session_id, connected_at FROM remote_live_sessions WHERE node_id=$1`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var protocol, id string
		var at time.Time
		if err = rows.Scan(&protocol, &id, &at); err != nil {
			return nil, err
		}
		out[protocol+":"+id] = at.UTC()
	}
	return out, rows.Err()
}

func (s *Service) replaceLive(ctx context.Context, nodeID int64, rows []LiveSession, reliable []string) error {
	partial := reliable != nil
	allowed := map[string]bool{}
	for _, name := range reliable {
		if name == "l2tp" {
			name = "l2tp_ipsec"
		}
		switch name {
		case "openvpn", "wireguard", "anyconnect", "l2tp_ipsec":
			allowed[name] = true
		}
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var seenAt map[string]time.Time
		for _, row := range rows {
			if row.Connected <= 0 || row.Protocol == "wireguard" {
				var err error
				if seenAt, err = liveSeenAt(ctx, tx, nodeID); err != nil {
					return err
				}
				break
			}
		}
		index := map[string]int{}
		var protocols, ids, names, addresses, resources []string
		var connected []time.Time
		var received, sent []int64
		for _, row := range rows {
			protocol := row.Protocol
			if protocol == "l2tp" {
				protocol = "l2tp_ipsec"
			}
			switch protocol {
			case "openvpn", "wireguard", "anyconnect", "l2tp_ipsec":
			default:
				continue
			}
			if partial && !allowed[protocol] {
				continue
			}
			if row.SessionID == "" || len(row.SessionID) > 128 || containsColon(row.SessionID) || row.Username == "" || len(row.Username) > 96 {
				continue
			}
			if row.RX < 0 {
				row.RX = 0
			}
			if row.TX < 0 {
				row.TX = 0
			}
			when := time.Unix(row.Connected, 0).UTC()
			if row.Connected <= 0 {
				when = time.Now().UTC()
			}
			if prior, ok := seenAt[protocol+":"+row.SessionID]; ok && (row.Connected <= 0 || protocol == "wireguard") {
				when = prior
			}
			resource := ""
			if validResource(row.ResourceID) {
				resource = row.ResourceID
			}
			key := protocol + ":" + row.SessionID
			at, seen := index[key]
			if !seen {
				at = len(ids)
				index[key] = at
				protocols, ids, names, addresses, resources = append(protocols, ""), append(ids, ""), append(names, ""), append(addresses, ""), append(resources, "")
				connected, received, sent = append(connected, time.Time{}), append(received, 0), append(sent, 0)
			}
			protocols[at], ids[at], names[at], addresses[at], resources[at] = protocol, row.SessionID, row.Username, clip(row.ClientIP, 64), resource
			connected[at], received[at], sent[at] = when, row.RX, row.TX
		}
		scope := []string{"openvpn", "wireguard", "anyconnect", "l2tp_ipsec"}
		if partial {
			scope = scope[:0]
			for protocol := range allowed {
				scope = append(scope, protocol)
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM remote_live_sessions l WHERE l.node_id=$1 AND l.protocol = ANY($2::text[])
AND (l.protocol, l.session_id) NOT IN (SELECT p, i FROM unnest($3::text[], $4::text[]) AS x(p, i))`, nodeID, scope, protocols, ids); err != nil {
			return err
		}
		if len(ids) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO remote_live_sessions(node_id, protocol, session_id, username, client_ip, connected_at, rx_bytes, tx_bytes, resource_id)
SELECT $1, p, i, u, a, c, r, t, o FROM (SELECT p, i, u, a, c, r, t, NULLIF(o,'')::uuid FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::bigint[], $8::bigint[], $9::text[]) AS x(p, i, u, a, c, r, t, o)
 EXCEPT SELECT protocol, session_id, username, client_ip, connected_at, rx_bytes, tx_bytes, resource_id FROM remote_live_sessions WHERE node_id=$1) AS x(p, i, u, a, c, r, t, o)
ON CONFLICT (node_id, protocol, session_id) DO UPDATE SET username=EXCLUDED.username, client_ip=EXCLUDED.client_ip, connected_at=EXCLUDED.connected_at, rx_bytes=EXCLUDED.rx_bytes, tx_bytes=EXCLUDED.tx_bytes, resource_id=EXCLUDED.resource_id`, nodeID, protocols, ids, names, addresses, connected, received, sent, resources); err != nil {
				return err
			}
		}
		if len(ids) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO subscription_presence(resource_id,node_id,protocol,seen_at)
    SELECT DISTINCT u.resource_id,$1,x.p,statement_timestamp()
    FROM unnest($2::text[],$3::text[],$4::text[],$5::timestamptz[]) AS x(p,o,n,c)
    JOIN user_accounts u ON NOT u.deleted AND u.active
      AND ((x.o<>'' AND u.resource_id=NULLIF(x.o,'')::uuid) OR (x.o='' AND u.username=x.n))
      AND date_trunc('second',u.created_at) <= x.c AND x.c <= statement_timestamp()
    JOIN user_assignments g ON g.resource_id=u.resource_id AND g.desired
    JOIN user_locations l ON l.node_id=g.node_id AND l.id=$1 AND NOT l.is_main
    WHERE u.policy->>(CASE x.p WHEN 'l2tp_ipsec' THEN 'l2tp' ELSE x.p END || '_enabled')='true'
    ON CONFLICT(resource_id,node_id,protocol) DO UPDATE SET seen_at=EXCLUDED.seen_at
    WHERE subscription_presence.seen_at < EXCLUDED.seen_at - interval '10 seconds'`, nodeID, protocols, resources, names, connected); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM remote_sessions s WHERE s.node_id=$1 AND NOT EXISTS (SELECT 1 FROM remote_live_sessions l WHERE l.node_id=s.node_id AND l.username=s.username)`, nodeID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO remote_sessions(node_id, username, sessions)
SELECT $1, username, n FROM (SELECT username, count(*)::int FROM remote_live_sessions WHERE node_id=$1 GROUP BY username
 EXCEPT SELECT username, sessions FROM remote_sessions WHERE node_id=$1) AS x(username, n)
ON CONFLICT (node_id, username) DO UPDATE SET sessions=EXCLUDED.sessions`, nodeID)
		if err != nil {
			return err
		}
		if !partial {
			return nil
		}
		for protocol := range allowed {
			if _, err = tx.Exec(ctx, `WITH live AS (
  SELECT r.session_id, u.resource_id, row_number() OVER (PARTITION BY u.resource_id ORDER BY r.connected_at, r.session_id) AS n
  FROM remote_live_sessions r
  JOIN user_accounts u ON NOT u.deleted AND ((r.resource_id IS NOT NULL AND u.resource_id=r.resource_id) OR (r.resource_id IS NULL AND u.username=r.username))
  WHERE r.node_id=$1 AND r.protocol=$2
  AND NOT EXISTS (SELECT 1 FROM session_seats s WHERE s.node_id=r.node_id AND s.protocol=r.protocol AND s.instance_id=r.session_id)
), pending AS (
  SELECT s.instance_id, s.resource_id, row_number() OVER (PARTITION BY s.resource_id ORDER BY s.created_at, s.instance_id) AS n
  FROM session_seats s
  WHERE s.node_id=$1 AND s.protocol=$2
  AND NOT EXISTS (SELECT 1 FROM remote_live_sessions r WHERE r.node_id=s.node_id AND r.protocol=s.protocol AND r.session_id=s.instance_id)
)
UPDATE session_seats s SET instance_id=live.session_id
FROM pending p JOIN live ON live.resource_id=p.resource_id AND live.n=p.n
WHERE s.node_id=$1 AND s.protocol=$2 AND s.instance_id=p.instance_id`, nodeID, protocol); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO session_seats(node_id, protocol, instance_id, resource_id, username)
SELECT x.node_id, x.protocol, x.session_id, x.resource_id, x.username FROM (
  SELECT r.node_id, r.protocol, r.session_id, u.resource_id, r.username, u.policy,
  row_number() OVER (PARTITION BY u.resource_id ORDER BY r.connected_at, r.session_id) AS n
  FROM remote_live_sessions r
  JOIN user_accounts u ON NOT u.deleted AND ((r.resource_id IS NOT NULL AND u.resource_id=r.resource_id) OR (r.resource_id IS NULL AND u.username=r.username))
  WHERE r.node_id=$1 AND r.protocol=$2
  AND NOT EXISTS (SELECT 1 FROM session_seats s WHERE s.node_id=r.node_id AND s.protocol=r.protocol AND s.instance_id=r.session_id)
) x
WHERE COALESCE(NULLIF(x.policy->>'connection_mode',''),'strict')<>'strict'
OR jsonb_typeof(x.policy->'max_connections') IS DISTINCT FROM 'number'
OR (x.policy->>'max_connections')::numeric < 1
OR (SELECT count(*) FROM session_seats s WHERE s.resource_id=x.resource_id) + x.n <= (x.policy->>'max_connections')::numeric
ON CONFLICT (node_id, protocol, instance_id) DO NOTHING`, nodeID, protocol); err != nil {
				return err
			}
			release := `DELETE FROM session_seats s WHERE s.node_id=$1 AND s.protocol=$2 AND NOT EXISTS (
SELECT 1 FROM remote_live_sessions r WHERE r.node_id=s.node_id AND r.protocol=s.protocol AND r.session_id=s.instance_id)
AND s.created_at < clock_timestamp() - interval '30 seconds'`
			if _, err = tx.Exec(ctx, release, nodeID, protocol); err != nil {
				return err
			}
		}
		return nil
	})
}

func containsColon(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == ':' {
			return true
		}
	}
	return false
}

func clip(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
