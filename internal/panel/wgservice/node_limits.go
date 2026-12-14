package wgservice

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"github.com/jackc/pgx/v5"
)

func (s *Service) NodeLimits(ctx context.Context, nodeID int64) ([]nodesvc.DesiredAccount, bool, error) {
	if nodeID < 2 {
		return nil, false, ErrInvalid
	}
	now := time.Now()
	scope := nodeScopes.of(nodeID)
	full := scope.fullDue(now)
	var out []nodesvc.DesiredAccount
	var alerts []ClosedNotice
	var picked map[int64]sentAccount
	local := sessioncount.PublishedAll()
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		out, alerts, picked = nil, nil, map[int64]sentAccount{}
		var nodeUUID string
		var protocols []string
		if err := tx.QueryRow(ctx, `SELECT l.node_id::text, n.protocols FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE n.id=$1`, nodeID).Scan(&nodeUUID, &protocols); err != nil {
			return err
		}
		installed := map[string]bool{}
		for _, protocol := range protocols {
			installed[protocol] = true
		}
		rows, err := tx.Query(ctx, `SELECT u.id, u.username, u.resource_id::text, u.active, u.reseller_hold, u.policy, u.revision,
`+nodeLimitsLive+`, COALESCE(e.n,0)
FROM remote_assignments a JOIN user_accounts u ON u.id=a.user_id
LEFT JOIN (SELECT username, SUM(sessions)::int AS n FROM remote_sessions WHERE node_id<>$1 GROUP BY username) e ON e.username=u.username
WHERE a.node_id=$1 AND NOT u.deleted ORDER BY u.id`, nodeID)
		if err != nil {
			return err
		}
		type row struct {
			name, resource     string
			number, revision   int64
			elsewhere          int
			active, hold, live bool
			raw                []byte
		}
		var pending []row
		for rows.Next() {
			var item row
			if err = rows.Scan(&item.number, &item.name, &item.resource, &item.active, &item.hold, &item.raw, &item.revision, &item.live, &item.elsewhere); err != nil {
				rows.Close()
				return err
			}
			item.raw = append([]byte(nil), item.raw...)
			pending = append(pending, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, item := range pending {
			if !command.ValidLoginName(item.name) || !command.ValidID(item.resource) {
				continue
			}
			if item.live {
				scope.see(item.number, now)
			}
			if !full && !scope.wanted(item.number, item.revision, item.elsewhere+local[item.name], now) {
				continue
			}
			picked[item.number] = sentAccount{revision: item.revision, elsewhere: item.elsewhere + local[item.name]}
			var policy users.Policy
			if json.Unmarshal(item.raw, &policy) != nil {
				continue
			}
			if err = s.noteNodeFirst(ctx, tx, nodeID, item.number, item.name, &policy); err != nil {
				return err
			}
			suspended := policy.QuotaSuspended
			active, policy, err := s.settleAccount(ctx, tx, item.number, item.name, item.resource, item.active, item.hold, policy, &alerts)
			if err != nil {
				return err
			}
			next := picked[item.number]
			if active != item.active || policy.QuotaSuspended != suspended {
				next.revision = item.revision + 1
			}
			account, err := s.desiredAccount(ctx, tx, nodeID, nodeUUID, item.name, item.resource, active, policy, installed, false)
			if err != nil {
				return err
			}
			next.elsewhere = account.SessionsElsewhere
			picked[item.number] = next
			out = append(out, account)
		}
		if out == nil {
			out = []nodesvc.DesiredAccount{}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	scope.sent(picked, full, now)
	if len(alerts) > 0 && NotifyClosures != nil {
		NotifyClosures(alerts)
	}
	return out, !full, nil
}

func (s *Service) LiveLoginNames() []string {
	roots := []string{
		"/var/lib/apadana/openvpn/live",
		"/var/lib/apadana/ocserv/live",
		"/var/lib/apadana/l2tp/live",
		"/var/lib/apadana/wireguard/live",
	}
	seen := map[string]bool{}
	var names []string
	for _, root := range roots {
		users, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, user := range users {
			if !user.IsDir() {
				continue
			}
			slots, err := os.ReadDir(root + "/" + user.Name())
			if err != nil {
				continue
			}
			live := false
			for _, slot := range slots {
				if !slot.IsDir() {
					live = true
					break
				}
			}
			if !live || seen[user.Name()] {
				continue
			}
			seen[user.Name()] = true
			names = append(names, user.Name())
		}
	}
	return names
}

func (s *Service) NoteFirstConnection(ctx context.Context, names []string) error {
	if s == nil || len(names) == 0 {
		return nil
	}
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		clean = append(clean, name)
	}
	if len(clean) == 0 {
		return nil
	}
	now := time.Now().Unix()
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE user_accounts SET policy=jsonb_set(policy, '{node_first_unix}', to_jsonb($2::bigint), true)
WHERE NOT deleted AND policy->>'expiry_type'='first_connection'
AND COALESCE(NULLIF(policy->>'node_first_unix','')::bigint,0)=0
AND (username = ANY($1::text[]) OR resource_id::text = ANY($1::text[]))`, clean, now)
		return err
	})
	if err != nil {
		return serviceError(ctx, err)
	}
	return nil
}

func (s *Service) noteNodeFirst(ctx context.Context, tx pgx.Tx, nodeID, userID int64, name string, policy *users.Policy) error {
	if policy == nil || policy.ExpiryType != "first_connection" || policy.NodeFirstUnix > 0 || policy.ExpiryDays == nil {
		return nil
	}
	var live int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM remote_live_sessions s JOIN user_accounts u ON u.id=$2 AND NOT u.deleted AND ((s.resource_id IS NOT NULL AND s.resource_id=u.resource_id) OR (s.resource_id IS NULL AND s.username=u.username)) WHERE s.node_id=$1`, nodeID, userID).Scan(&live); err != nil {
		return err
	}
	if live < 1 {
		return nil
	}
	now := time.Now().Unix()
	tag, err := tx.Exec(ctx, `UPDATE user_accounts SET policy=jsonb_set(policy, '{node_first_unix}', to_jsonb($2::bigint), true) WHERE id=$1 AND COALESCE(NULLIF(policy->>'node_first_unix','')::bigint,0)=0`, userID, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		policy.NodeFirstUnix = now
	}
	return nil
}

func (s *Service) settleAccount(ctx context.Context, tx pgx.Tx, userID int64, name, resource string, active, hold bool, policy users.Policy, alerts *[]ClosedNotice) (bool, users.Policy, error) {
	view, err := s.accessResult(ctx, tx, resource, policy)
	if err != nil {
		return active, policy, err
	}
	nextActive, suspended, changed := decideAccount(active, policy.QuotaSuspended, hold, view.Quota, view.Expired)
	if !changed {
		return active, policy, nil
	}
	tag, err := tx.Exec(ctx, `UPDATE user_accounts SET active=$2, policy=jsonb_set(policy, '{quota_suspended}', to_jsonb($3::boolean), true), revision=revision+1, updated_at=clock_timestamp() WHERE id=$1 AND NOT reseller_hold`, userID, nextActive, suspended)
	if err != nil {
		return active, policy, err
	}
	if tag.RowsAffected() != 1 {
		return active, policy, nil
	}
	if _, err = tx.Exec(ctx, `UPDATE wireguard_user_policy_intents p SET account_revision=u.revision FROM user_accounts u WHERE p.user_id=u.resource_id AND u.id=$1`, userID); err != nil {
		return active, policy, err
	}
	policy.QuotaSuspended = suspended
	if active && !nextActive && (view.Quota || view.Expired) {
		var owner string
		if err = tx.QueryRow(ctx, `SELECT COALESCE(a.username,'') FROM user_accounts u LEFT JOIN identity_admins a ON a.id=u.owner_id AND a.role='reseller' WHERE u.id=$1`, userID).Scan(&owner); err != nil {
			return active, policy, err
		}
		notice := closureNotice(name, owner, view, policy.VolumeBytes)
		fresh, err := claimClosure(ctx, tx, userID, notice.Kind)
		if err != nil {
			return active, policy, err
		}
		if fresh && alerts != nil {
			*alerts = append(*alerts, notice)
		}
	}
	return nextActive, policy, nil
}

func (s *Service) resumeRaisedVolume(ctx context.Context, tx pgx.Tx, before, after users.Account) (users.Account, error) {
	if after.Deleted || after.ID < 1 {
		return after, nil
	}
	var hold bool
	if err := tx.QueryRow(ctx, `SELECT reseller_hold FROM user_accounts WHERE id=$1`, after.ID).Scan(&hold); err != nil {
		return after, err
	}
	prev := int64(0)
	if before.Policy.VolumeBytes != nil && *before.Policy.VolumeBytes > 0 {
		prev = *before.Policy.VolumeBytes
	}
	unlimited := after.Policy.VolumeBytes == nil || *after.Policy.VolumeBytes <= 0
	next := int64(0)
	if !unlimited {
		next = *after.Policy.VolumeBytes
	}
	view, err := s.accessResult(ctx, tx, after.ResourceID, after.Policy)
	if err != nil {
		return after, err
	}
	var hasNodes bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_assignments WHERE resource_id=$1 AND desired)`, after.ResourceID).Scan(&hasNodes); err != nil {
		return after, err
	}
	active, suspended, changed := resumeQuota(after.Active, after.Policy.QuotaSuspended, hold, view.Expired, view.Used, prev, next, unlimited, hasNodes)
	if !changed {
		return after, nil
	}
	if _, err = tx.Exec(ctx, `UPDATE user_accounts SET active=$2, policy=jsonb_set(policy, '{quota_suspended}', to_jsonb($3::boolean), true), revision=revision+1, updated_at=clock_timestamp() WHERE id=$1 AND NOT reseller_hold`, after.ID, active, suspended); err != nil {
		return after, err
	}
	return s.users.GetTx(ctx, tx, after.ID)
}

const nodeLimitsLive = `COALESCE(u.resource_id IN (SELECT resource_id FROM remote_live_sessions WHERE node_id=$1 AND resource_id IS NOT NULL) OR u.username IN (SELECT username FROM remote_live_sessions WHERE node_id=$1 AND resource_id IS NULL), false)`
