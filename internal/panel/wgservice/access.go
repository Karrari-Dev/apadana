package wgservice

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const accessPolicyID = "11111111-1111-4111-8111-111111111111"

func sharedVolume(userUp, userDown, storedUp, storedDown, liveUp, liveDown int64) (int64, int64, error) {
	baseUp, err := subNonNegative(userUp, storedUp)
	if err != nil {
		return 0, 0, err
	}
	baseDown, err := subNonNegative(userDown, storedDown)
	if err != nil {
		return 0, 0, err
	}
	up, err := addNonNegative(baseUp, liveUp)
	if err != nil {
		return 0, 0, err
	}
	down, err := addNonNegative(baseDown, liveDown)
	if err != nil {
		return 0, 0, err
	}
	return up, down, nil
}

func subNonNegative(total, part int64) (int64, error) {
	if total < 0 || part < 0 || part > total {
		return 0, ErrStorage
	}
	return total - part, nil
}

func quotaClosed(limit *int64, up, down int64) (bool, error) {
	snapshot, err := wgpolicy.New(wgpolicy.Spec{
		Version: wgpolicy.Version, UserID: accessPolicyID, NodeID: accessPolicyID,
		ResourceID: accessPolicyID, Lifetime: accessPolicyID, MeterEpoch: accessPolicyID,
		Generation: 1, Revision: 1, VolumeBytes: limit, ConnectionMode: "unlimited", ExpiryMode: "none",
	})
	if err != nil {
		return false, err
	}
	return snapshot.QuotaReached(up, down)
}

func expiryClosed(deadline, now int64) bool {
	return deadline > 0 && now >= deadline
}

func addNonNegative(a, b int64) (int64, error) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, ErrStorage
	}
	return a + b, nil
}

func (s *Service) accessClosed(ctx context.Context, tx pgx.Tx, resourceID string, policy users.Policy) (bool, error) {
	view, err := s.accessResult(ctx, tx, resourceID, policy)
	if err != nil {
		return false, err
	}
	return view.Quota || view.Expired, nil
}

type accessResult struct {
	Used    int64
	Quota   bool
	Expired bool
	Expiry  int64
}

func (s *Service) accessResult(ctx context.Context, tx pgx.Tx, resourceID string, policy users.Policy) (accessResult, error) {
	rows, err := accessRows(ctx, tx, []string{resourceID})
	if err != nil {
		return accessResult{}, err
	}
	return s.accessFrom(resourceID, policy, rows[resourceID])
}

func (s *Service) accessFrom(resourceID string, policy users.Policy, row accessRow) (accessResult, error) {
	live := s.openVPNLiveCredit(resourceID)
	up, down, err := sharedVolume(row.userUp, row.userDown, row.storedUp, row.storedDown, live.UploadBytes, live.DownloadBytes)
	if err != nil {
		return accessResult{}, err
	}
	cisco := s.ocservLiveCredit(resourceID)
	if up, err = addNonNegative(up, cisco.UploadBytes); err != nil {
		return accessResult{}, err
	}
	if down, err = addNonNegative(down, cisco.DownloadBytes); err != nil {
		return accessResult{}, err
	}
	if up, err = addNonNegative(up, row.remoteUp); err != nil {
		return accessResult{}, err
	}
	if down, err = addNonNegative(down, row.remoteDown); err != nil {
		return accessResult{}, err
	}
	if row.cutUp != nil || row.cutDown != nil || row.lateUp != nil || row.lateDown != nil {
		if row.cutUp == nil || row.cutDown == nil || row.lateUp == nil || row.lateDown == nil {
			return accessResult{}, ErrStorage
		}
		excludedUp, err := addNonNegative(*row.cutUp, *row.lateUp)
		if err != nil {
			return accessResult{}, err
		}
		excludedDown, err := addNonNegative(*row.cutDown, *row.lateDown)
		if err != nil {
			return accessResult{}, err
		}
		period, err := accounting.PeriodUsage(accounting.Credit{UploadBytes: up, DownloadBytes: down}, accounting.Credit{UploadBytes: excludedUp, DownloadBytes: excludedDown})
		if err != nil {
			return accessResult{}, err
		}
		up, down = period.UploadBytes, period.DownloadBytes
	}
	reached, err := quotaClosed(policy.VolumeBytes, up, down)
	if err != nil {
		return accessResult{}, err
	}
	used, err := addNonNegative(up, down)
	if err != nil {
		return accessResult{}, err
	}
	deadline, now := row.deadline, row.now
	if !row.intent {
		deadline, now = 0, time.Now().Unix()
	}
	first := policy.NodeFirstUnix
	if row.meter > first {
		first = row.meter
	}
	expiry := resolvedExpiry(policy, deadline, first)
	return accessResult{Used: used, Quota: reached, Expired: expiryClosed(expiry, now), Expiry: expiry}, nil
}

func resolvedExpiry(policy users.Policy, deadline, first int64) int64 {
	if policy.ExpiryAt != nil {
		return policy.ExpiryAt.Unix()
	}
	if policy.ExpiryType == "first_connection" {
		if policy.ExpiryDays == nil || *policy.ExpiryDays < 1 || first <= 0 {
			return 0
		}
		return first + *policy.ExpiryDays*86400
	}
	return deadline
}

func remainingBytes(limit *int64, used int64) int64 {
	if limit == nil || *limit <= 0 {
		return -1
	}
	if used < 0 {
		used = 0
	}
	if used >= *limit {
		return 0
	}
	return *limit - used
}

const accessCandidateSQL = `
WITH live AS (
 SELECT v.user_id, v.upload_bytes, v.download_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid, upload_bytes bigint, download_bytes bigint)
), remote_totals AS (
 SELECT x.user_id, SUM(x.up) AS up, SUM(x.down) AS down FROM (
  SELECT r.owner_id AS user_id, GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0)) AS up, GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0)) AS down
  FROM remote_usage r LEFT JOIN remote_usage_baselines b ON b.user_id=r.owner_id AND b.node_id=r.node_id
  WHERE r.owner_id IS NOT NULL
  UNION ALL
  SELECT a.resource_id, GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0)), GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))
  FROM remote_usage r JOIN user_accounts a ON a.username=r.username LEFT JOIN remote_usage_baselines b ON b.user_id=a.resource_id AND b.node_id=r.node_id
  WHERE r.owner_id IS NULL
 ) x GROUP BY x.user_id
), usage AS (
 SELECT u.id, p.state,
  CASE WHEN (u.policy->>'volume_bytes') ~ '^[0-9]{1,18}$' THEN (u.policy->>'volume_bytes')::bigint ELSE NULL END AS volume,
  GREATEST(COALESCE(ut.upload_bytes,0) - COALESCE(ot.upload_bytes,0) + COALESCE(live.upload_bytes,0) + COALESCE(remote.up,0) - COALESCE(bp.cutoff_upload_bytes,0) - COALESCE(bp.late_upload_bytes,0), 0) AS up,
  GREATEST(COALESCE(ut.download_bytes,0) - COALESCE(ot.download_bytes,0) + COALESCE(live.download_bytes,0) + COALESCE(remote.down,0) - COALESCE(bp.cutoff_download_bytes,0) - COALESCE(bp.late_download_bytes,0), 0) AS down,
  CASE
   WHEN u.policy->>'expiry_type'='first_connection' AND (u.policy->>'expiry_days') ~ '^[0-9]{1,4}$'
    THEN CASE WHEN GREATEST(COALESCE(NULLIF(u.policy->>'node_first_unix','')::bigint,0), COALESCE(m.first_observed_unix,0)) > 0
     THEN GREATEST(COALESCE(NULLIF(u.policy->>'node_first_unix','')::bigint,0), COALESCE(m.first_observed_unix,0)) + (u.policy->>'expiry_days')::bigint * 86400
     ELSE 0 END
   WHEN u.policy->>'expiry_type'='fixed' AND (u.policy->>'expiry_at') IS NOT NULL THEN EXTRACT(EPOCH FROM (u.policy->>'expiry_at')::timestamptz)::bigint
   ELSE COALESCE(i.deadline_unix,0)
  END AS deadline,
  EXTRACT(EPOCH FROM clock_timestamp())::bigint AS now_unix
 FROM user_accounts u
 JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.is_current
 JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
 LEFT JOIN accounting_user_totals ut ON ut.user_id=u.resource_id
 LEFT JOIN accounting_protocol_totals ot ON ot.user_id=u.resource_id AND ot.protocol='openvpn'
 LEFT JOIN live ON live.user_id=u.resource_id
 LEFT JOIN accounting_billing_periods bp ON bp.user_id=u.resource_id AND bp.closed_at IS NULL
 LEFT JOIN remote_totals remote ON remote.user_id=u.resource_id
 LEFT JOIN wireguard_user_policy_intents i ON i.user_id=u.resource_id
 LEFT JOIN wireguard_user_meters m ON m.user_id=u.resource_id
 WHERE NOT u.deleted AND u.active AND p.state IN ('active','disabled') AND u.id > $2
 AND COALESCE(ot.upload_bytes,0) <= COALESCE(ut.upload_bytes,0)
 AND COALESCE(ot.download_bytes,0) <= COALESCE(ut.download_bytes,0)
)
SELECT DISTINCT id FROM usage
WHERE (state='active' AND (
   (volume IS NOT NULL AND volume > 0 AND (up >= volume OR down >= volume - up))
   OR (deadline > 0 AND deadline <= now_unix)))
 OR (state='disabled' AND NOT (
   (volume IS NOT NULL AND volume > 0 AND (up >= volume OR down >= volume - up))
   OR (deadline > 0 AND deadline <= now_unix)))
ORDER BY id
LIMIT 64`

func (s *Service) EnforceAccess(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var cursor int64
	var batch []ClosedNotice
	for {
		var ids []int64
		err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			rows, err := tx.Query(ctx, accessCandidateSQL, s.liveUsageJSON(), cursor)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id int64
				if err = rows.Scan(&id); err != nil {
					return err
				}
				ids = append(ids, id)
			}
			return rows.Err()
		})
		if err != nil {
			return serviceError(ctx, err)
		}
		for _, id := range ids {
			if err = ctx.Err(); err != nil {
				return err
			}
			notice, err := s.enforceOne(ctx, id)
			if err != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if notice.Kind != "" {
				batch = append(batch, notice)
			}
			cursor = id
		}
		if len(ids) < 64 {
			break
		}
	}
	extra, err := s.closedWithoutWireGuard(ctx)
	if err != nil {
		return serviceError(ctx, err)
	}
	batch = append(batch, extra...)
	if NotifyClosures != nil {
		if fresh := freshClosures(batch); len(fresh) > 0 {
			NotifyClosures(fresh)
		}
	}
	return nil
}

func placementWork(snapshot mutationSnapshot) bool {
	for _, item := range snapshot.placements {
		if item.action != "" && item.action != "none" {
			return true
		}
	}
	return false
}

type ClosedNotice struct {
	Username string
	Owner    string
	Reason   string
	Expiry   int64
	Kind     string
	Used     int64
	Limit    int64
}

var NotifyClosures func([]ClosedNotice)

var closureSeen struct {
	sync.Mutex
	open map[string]bool
}

func freshClosures(items []ClosedNotice) []ClosedNotice {
	closureSeen.Lock()
	defer closureSeen.Unlock()
	if closureSeen.open == nil {
		closureSeen.open = map[string]bool{}
	}
	now := map[string]bool{}
	for _, item := range items {
		if item.Username != "" {
			now[item.Username] = true
		}
	}
	for name := range closureSeen.open {
		if !now[name] {
			delete(closureSeen.open, name)
		}
	}
	out := make([]ClosedNotice, 0, len(items))
	for _, item := range items {
		if item.Username == "" || closureSeen.open[item.Username] {
			continue
		}
		closureSeen.open[item.Username] = true
		out = append(out, item)
	}
	return out
}

func closureNotice(username, owner string, view accessResult, limit *int64) ClosedNotice {
	item := ClosedNotice{Username: username, Owner: owner, Used: view.Used}
	if limit != nil && *limit > 0 {
		item.Limit = *limit
	}
	switch {
	case view.Quota && view.Expired:
		item.Kind = "both"
		item.Reason = "date passed and data limit reached"
	case view.Quota:
		item.Kind = "data"
		item.Reason = "data limit reached"
	case view.Expired:
		item.Kind = "time"
		item.Reason = "subscription date passed"
		item.Expiry = view.Expiry
	}
	return item
}

func suspending(snapshot mutationSnapshot) bool {
	for _, item := range snapshot.placements {
		if item.action == "suspend" || item.action == "epoch_suspend" {
			return true
		}
	}
	return false
}

func (s *Service) enforceOne(ctx context.Context, id int64) (ClosedNotice, error) {
	op, err := randomUUID()
	if err != nil {
		return ClosedNotice{}, ErrStorage
	}
	var request mutationRequest
	var snapshot mutationSnapshot
	var notice ClosedNotice
	defer func() { clear(snapshot.placements) }()
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, err := s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.Deleted || !enabled(current.Intent) {
			return nil
		}
		control := actionControl{OperationID: op, Kind: "hold", UserID: current.ID, ExpectedRevision: current.Revision}
		raw, err := encodeControl(control)
		if err != nil {
			return err
		}
		request = mutationRequest{control: control, raw: raw}
		view, err := s.accessResult(ctx, tx, current.ResourceID, current.Policy)
		if err != nil {
			return err
		}
		var owner string
		if scanErr := tx.QueryRow(ctx, `SELECT COALESCE(username,'') FROM identity_admins WHERE id=$1 AND role='reseller'`, current.OwnerID).Scan(&owner); scanErr != nil && !errors.Is(scanErr, pgx.ErrNoRows) {
			return scanErr
		}
		notice = closureNotice(current.Username, owner, view, current.Policy.VolumeBytes)
		snapshot, err = s.snapshot(ctx, tx, current, request)
		return err
	})
	if err != nil || !placementWork(snapshot) {
		return ClosedNotice{}, serviceError(ctx, err)
	}
	if err = s.prepareMutation(ctx, &snapshot); err != nil {
		return ClosedNotice{}, err
	}
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, err := s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.Deleted || current.Revision != snapshot.before.Revision || current.Revision != request.control.ExpectedRevision || !enabled(current.Intent) {
			return ErrConflict
		}
		if err = s.recheckPlacements(ctx, tx, current, snapshot); err != nil {
			return err
		}
		if err = s.ensureDesiredPolicy(ctx, tx, current); err != nil {
			return err
		}
		proof, err := s.applyPlacements(ctx, tx, current, snapshot)
		if err != nil {
			return err
		}
		return s.recordAction(ctx, tx, current.OwnerID, request, proof)
	})
	if err != nil || !suspending(snapshot) {
		return ClosedNotice{}, serviceError(ctx, err)
	}
	if notice.Kind == "" {
		return notice, nil
	}
	fresh, err := claimClosure(ctx, s.pool, id, notice.Kind)
	if err != nil || !fresh {
		return ClosedNotice{}, serviceError(ctx, err)
	}
	return notice, nil
}

type closureExec interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func claimClosure(ctx context.Context, db closureExec, id int64, kind string) (bool, error) {
	tag, err := db.Exec(ctx, `INSERT INTO user_closure_alerts(user_id, kind) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING`, id, kind)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

const closedPlainSelect = `
SELECT u.id, u.username, COALESCE(a.username, ''),
 CASE WHEN (u.policy->>'volume_bytes') ~ '^[0-9]{1,18}$' THEN (u.policy->>'volume_bytes')::bigint ELSE NULL END,
 GREATEST(COALESCE(ut.upload_bytes,0) - COALESCE(ot.upload_bytes,0) + COALESCE(remote.up,0) - COALESCE(bp.cutoff_upload_bytes,0) - COALESCE(bp.late_upload_bytes,0), 0),
 GREATEST(COALESCE(ut.download_bytes,0) - COALESCE(ot.download_bytes,0) + COALESCE(remote.down,0) - COALESCE(bp.cutoff_download_bytes,0) - COALESCE(bp.late_download_bytes,0), 0),
 CASE
  WHEN u.policy->>'expiry_type'='first_connection' AND (u.policy->>'expiry_days') ~ '^[0-9]{1,4}$'
   THEN CASE WHEN GREATEST(COALESCE(NULLIF(u.policy->>'node_first_unix','')::bigint,0), COALESCE(m.first_observed_unix,0)) > 0
    THEN GREATEST(COALESCE(NULLIF(u.policy->>'node_first_unix','')::bigint,0), COALESCE(m.first_observed_unix,0)) + (u.policy->>'expiry_days')::bigint * 86400
    ELSE 0 END
  WHEN u.policy->>'expiry_type'='fixed' AND (u.policy->>'expiry_at') IS NOT NULL THEN EXTRACT(EPOCH FROM (u.policy->>'expiry_at')::timestamptz)::bigint
  ELSE COALESCE(i.deadline_unix,0)
 END,
 EXTRACT(EPOCH FROM clock_timestamp())::bigint
FROM user_accounts u
LEFT JOIN identity_admins a ON a.id=u.owner_id AND a.role='reseller'
LEFT JOIN accounting_user_totals ut ON ut.user_id=u.resource_id
LEFT JOIN accounting_protocol_totals ot ON ot.user_id=u.resource_id AND ot.protocol='openvpn'
LEFT JOIN accounting_billing_periods bp ON bp.user_id=u.resource_id AND bp.closed_at IS NULL
LEFT JOIN LATERAL (
 SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0))),0) AS up,
        COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))),0) AS down
 FROM (SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id=u.resource_id
       UNION ALL
       SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id IS NULL AND username=u.username) r
 LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id
) remote ON true
LEFT JOIN wireguard_user_policy_intents i ON i.user_id=u.resource_id
LEFT JOIN wireguard_user_meters m ON m.user_id=u.resource_id
WHERE NOT u.deleted AND u.active
 AND NOT EXISTS (SELECT 1 FROM user_wireguard_bindings b WHERE b.user_resource_id=u.resource_id AND b.is_current)
 AND COALESCE(ot.upload_bytes,0) <= COALESCE(ut.upload_bytes,0)
 AND COALESCE(ot.download_bytes,0) <= COALESCE(ut.download_bytes,0)`

const closedPlainSQL = closedPlainSelect + `
 AND u.id > $1
 AND NOT EXISTS (SELECT 1 FROM user_closure_alerts c WHERE c.user_id=u.id)
ORDER BY u.id
LIMIT $2`

var (
	plainClosureMu    sync.Mutex
	plainClosureNext  time.Time
	plainCursor       int64
	plainClosureLimit = 200
)

func (s *Service) closedWithoutWireGuard(ctx context.Context) ([]ClosedNotice, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	plainClosureMu.Lock()
	ready := !time.Now().Before(plainClosureNext)
	plainClosureMu.Unlock()
	if !ready {
		return nil, nil
	}
	notices, err := s.closedWithoutWireGuardNow(ctx)
	if err != nil {
		return nil, err
	}
	plainClosureMu.Lock()
	plainClosureNext = time.Now().Add(10 * time.Second)
	plainClosureMu.Unlock()
	return notices, nil
}

func (s *Service) closedWithoutWireGuardNow(ctx context.Context) ([]ClosedNotice, error) {
	if err := s.forgetOpenClosures(ctx); err != nil {
		return nil, err
	}
	plainClosureMu.Lock()
	cursor := plainCursor
	limit := plainClosureLimit
	plainClosureMu.Unlock()
	if limit < 1 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, closedPlainSQL, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClosedNotice
	var ids []int64
	var kinds []string
	var scanned int
	var last int64
	for rows.Next() {
		id, notice, err := scanPlainClosure(rows)
		if err != nil {
			return nil, err
		}
		scanned++
		last = id
		if notice.Kind == "" {
			continue
		}
		out = append(out, notice)
		ids = append(ids, id)
		kinds = append(kinds, notice.Kind)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		claimed, err := s.pool.Query(ctx, `INSERT INTO user_closure_alerts(user_id, kind) SELECT * FROM unnest($1::bigint[], $2::text[]) ON CONFLICT (user_id) DO NOTHING RETURNING user_id`, ids, kinds)
		if err != nil {
			return nil, err
		}
		fresh := map[int64]bool{}
		for claimed.Next() {
			var id int64
			if err = claimed.Scan(&id); err != nil {
				claimed.Close()
				return nil, err
			}
			fresh[id] = true
		}
		err = claimed.Err()
		claimed.Close()
		if err != nil {
			return nil, err
		}
		kept := out[:0]
		for i, notice := range out {
			if fresh[ids[i]] {
				kept = append(kept, notice)
			}
		}
		out = kept
	}
	plainClosureMu.Lock()
	if scanned < limit {
		plainCursor = 0
	} else {
		plainCursor = last
	}
	plainClosureMu.Unlock()
	return out, nil
}

func (s *Service) forgetOpenClosures(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT c.user_id, u.deleted, u.active, u.resource_id::text, u.policy FROM user_closure_alerts c JOIN user_accounts u ON u.id=c.user_id`)
	if err != nil {
		return err
	}
	type alerted struct {
		id              int64
		deleted, active bool
		resource        string
		raw             []byte
	}
	var items []alerted
	for rows.Next() {
		var item alerted
		if err = rows.Scan(&item.id, &item.deleted, &item.active, &item.resource, &item.raw); err != nil {
			rows.Close()
			return err
		}
		item.raw = append([]byte(nil), item.raw...)
		items = append(items, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var drop []int64
	for _, item := range items {
		if item.deleted {
			drop = append(drop, item.id)
			continue
		}
		if !item.active {
			continue
		}
		var policy users.Policy
		if json.Unmarshal(item.raw, &policy) != nil {
			continue
		}
		var closed bool
		if err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			var accessErr error
			closed, accessErr = s.accessClosed(ctx, tx, item.resource, policy)
			return accessErr
		}); err != nil {
			return err
		}
		if !closed {
			drop = append(drop, item.id)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM user_closure_alerts WHERE user_id = ANY($1::bigint[])`, drop)
	return err
}

func scanPlainClosure(rows pgx.Rows) (int64, ClosedNotice, error) {
	var id int64
	var name, owner string
	var volume *int64
	var up, down, deadline, now int64
	if err := rows.Scan(&id, &name, &owner, &volume, &up, &down, &deadline, &now); err != nil {
		return 0, ClosedNotice{}, err
	}
	used, err := addNonNegative(up, down)
	if err != nil {
		return 0, ClosedNotice{}, err
	}
	quota := volume != nil && *volume > 0 && (up >= *volume || (up < *volume && down >= *volume-up))
	return id, closureNotice(name, owner, accessResult{Used: used, Quota: quota, Expired: deadline > 0 && deadline <= now, Expiry: deadline}, volume), nil
}
