package nodesvc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"apadana.local/apadana/internal/domain/command"
	"github.com/jackc/pgx/v5"
)

// A reused login keeps its accumulated total, but its reporting cursor moves
// to counters keyed by the new account ID. Old name-based reports may still
// grow when the previous VPN process delivers its final counters.
func resourceUsageEpoch(owner string) string {
	sum := sha256.Sum256([]byte("apadana remote usage resource " + owner))
	return hex.EncodeToString(sum[:16])
}

type ProtocolUserUsage struct {
	Epoch  string              `json:"epoch"`
	Counts map[string][2]int64 `json:"counts"`
}

type ProtocolUsageSnapshot struct {
	Epoch string                       `json:"epoch"`
	Users map[string]ProtocolUserUsage `json:"users"`
}

type remoteProtocolCount struct {
	User     string `json:"user_id"`
	Epoch    string `json:"epoch"`
	Protocol string `json:"protocol"`
	Upload   int64  `json:"upload_bytes"`
	Download int64  `json:"download_bytes"`
}

func validProtocolEpoch(epoch string) string {
	if len(epoch) != 32 || strings.ToLower(epoch) != epoch {
		return ""
	}
	if _, err := hex.DecodeString(epoch); err != nil {
		return ""
	}
	return epoch
}

func protocolUsageCounts(snapshot ProtocolUsageSnapshot) []remoteProtocolCount {
	if validProtocolEpoch(snapshot.Epoch) == "" {
		return nil
	}
	out := make([]remoteProtocolCount, 0, len(snapshot.Users))
	for user, usage := range snapshot.Users {
		if !command.ValidID(user) || validProtocolEpoch(usage.Epoch) == "" {
			continue
		}
		for _, proto := range []string{"openvpn", "wireguard", "ocserv", "l2tp"} {
			pair := usage.Counts[proto]
			if pair[0] < 0 || pair[1] < 0 || pair[0] == 0 && pair[1] == 0 {
				continue
			}
			out = append(out, remoteProtocolCount{User: user, Epoch: usage.Epoch, Protocol: proto, Upload: pair[0], Download: pair[1]})
		}
	}
	return out
}

func (s *Service) recordHeartbeatUsage(ctx context.Context, nodeID int64, beat Heartbeat) error {
	known, err := s.usageRows(ctx, nodeID, beat.Upload)
	if err != nil {
		return err
	}
	epoch := validProtocolEpoch(beat.ProtocolUsage.Epoch)
	type change struct {
		name, owner string
		pair        [2]int64
		resource    bool
	}
	updates := make([]change, 0)
	protocols := protocolUsageCounts(beat.ProtocolUsage)
	for username, pair := range beat.Upload {
		if username == "" || len(username) > 96 || pair[0] < 0 || pair[1] < 0 {
			continue
		}
		reported := strings.TrimSpace(beat.UsageOwners[username])
		if !validResource(reported) {
			reported = ""
		}
		row := known[username]
		live, stored := row.live, row.owner
		if reported != "" && live != "" && reported != live {
			continue
		}
		owner := ""
		if reported != "" {
			owner = reported
		} else if stored != "" && stored == live {
			owner = stored
		} else if stored != "" && stored != live {
			continue
		}
		resource := owner != "" && row.found && (stored != owner || row.protocolEpoch == resourceUsageEpoch(owner))
		if resource && epoch == "" {
			continue
		}
		if resource || !row.unchangedByEpoch(owner, epoch, pair[0], pair[1]) {
			updates = append(updates, change{name: username, owner: owner, pair: pair, resource: resource})
		}
	}
	if len(updates) == 0 && len(protocols) == 0 {
		return nil
	}
	sort.Slice(updates, func(i, j int) bool { return updates[i].name < updates[j].name })
	deltas := make(map[string]int64, len(updates))
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var locked int64
		if err := tx.QueryRow(ctx, `SELECT id FROM remote_nodes WHERE id=$1 FOR NO KEY UPDATE`, nodeID).Scan(&locked); err != nil {
			return err
		}
		if err := recordRemoteProtocolUsage(ctx, tx, nodeID, protocols); err != nil {
			return err
		}
		for _, update := range updates {
			cursor := epoch
			if update.resource {
				cursor = resourceUsageEpoch(update.owner)
				if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(upload_bytes),0)::bigint, COALESCE(SUM(download_bytes),0)::bigint
 FROM remote_usage_protocols WHERE node_id=$1 AND user_id=$2::uuid`, nodeID, update.owner).Scan(&update.pair[0], &update.pair[1]); err != nil {
					return err
				}
			}
			delta, err := recordRemoteUsage(ctx, tx, nodeID, update.name, update.owner, cursor, update.pair[0], update.pair[1])
			if err != nil {
				return err
			}
			if delta > 0 {
				deltas[update.name] = delta
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if RecordUsage != nil {
		for _, update := range updates {
			if delta := deltas[update.name]; delta > 0 {
				RecordUsage(ctx, update.name, delta)
			}
		}
	}
	return nil
}

func recordRemoteProtocolUsage(ctx context.Context, tx pgx.Tx, nodeID int64, rows []remoteProtocolCount) error {
	if len(rows) == 0 {
		return nil
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO remote_usage_protocols (node_id,user_id,epoch,protocol,upload_bytes,download_bytes)
 SELECT $1,u.resource_id,v.epoch,v.protocol,v.upload_bytes,v.download_bytes
 FROM jsonb_to_recordset($2::jsonb) AS v(user_id uuid,epoch text,protocol text,upload_bytes bigint,download_bytes bigint)
 JOIN user_accounts u ON u.resource_id=v.user_id AND NOT u.deleted
 WHERE EXISTS(SELECT 1 FROM remote_assignments a WHERE a.node_id=$1 AND a.user_id=u.id)
    OR EXISTS(SELECT 1 FROM remote_usage_protocols p WHERE p.node_id=$1 AND p.user_id=u.resource_id AND p.epoch=v.epoch AND p.protocol=v.protocol)
 ORDER BY u.resource_id, v.epoch, v.protocol
 ON CONFLICT (node_id,user_id,epoch,protocol) DO UPDATE SET
 upload_bytes=GREATEST(remote_usage_protocols.upload_bytes,EXCLUDED.upload_bytes),
 download_bytes=GREATEST(remote_usage_protocols.download_bytes,EXCLUDED.download_bytes)
 WHERE EXCLUDED.upload_bytes>remote_usage_protocols.upload_bytes OR EXCLUDED.download_bytes>remote_usage_protocols.download_bytes`, nodeID, payload)
	return err
}
