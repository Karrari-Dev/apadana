package wgservice

import (
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"context"
	"github.com/jackc/pgx/v5"
	"math"
	"time"
)

type WireGuardUsage struct {
	State         string     `json:"state"`
	UploadBytes   *int64     `json:"upload_bytes"`
	DownloadBytes *int64     `json:"download_bytes"`
	AccountedAt   *time.Time `json:"accounted_at"`
}
type WireGuardSync struct {
	NodeID          int64      `json:"node_id"`
	State           string     `json:"state"`
	Generation      int64      `json:"generation"`
	DesiredRevision int64      `json:"desired_revision"`
	AcknowledgedAt  *time.Time `json:"acknowledged_at"`
}
type UserProjection struct {
	Usage           WireGuardUsage
	Sync            []WireGuardSync
	Policy          *WireGuardPolicy
	AccountRevision int64
}

type WireGuardPolicy struct {
	State              string     `json:"state"`
	ExpiryMode         string     `json:"expiry_mode"`
	FirstObservedAt    *time.Time `json:"first_observed_at"`
	EffectiveExpiresAt *time.Time `json:"effective_expires_at"`
}

func (v UserProjection) PolicyForRevision(revision int64) *WireGuardPolicy {
	if revision < 1 || v.AccountRevision != revision || v.Policy == nil {
		return nil
	}
	p := *v.Policy
	if p.FirstObservedAt != nil {
		t := *p.FirstObservedAt
		p.FirstObservedAt = &t
	}
	if p.EffectiveExpiresAt != nil {
		t := *p.EffectiveExpiresAt
		p.EffectiveExpiresAt = &t
	}
	return &p
}

type policyProjectionRow struct {
	revision, days, deadline, first *int64
	mode, epoch                     *string
	at, anchor                      *time.Time
	matches                         bool
	nodeFirst                       int64
}

func projectWireGuardPolicy(revision int64, deleted bool, r policyProjectionRow) *WireGuardPolicy {
	const maxUnix int64 = 253402300799
	if deleted || revision < 1 || r.revision == nil || *r.revision != revision || r.mode == nil || r.deadline == nil || !r.matches || *r.deadline < 0 || *r.deadline > maxUnix {
		return nil
	}
	if (r.epoch == nil) != (r.first == nil) || r.epoch != nil && (!command.ValidID(*r.epoch) || *r.first < 0 || *r.first > maxUnix) {
		return nil
	}
	p := &WireGuardPolicy{State: "resolved", ExpiryMode: *r.mode}
	first := r.nodeFirst
	if r.first != nil {
		first = users.FirstUseUnix(first, *r.first)
	}
	if first > maxUnix {
		return nil
	}
	if first > 0 {
		t := time.Unix(first, 0).UTC()
		p.FirstObservedAt = &t
	}
	deadline := *r.deadline
	switch *r.mode {
	case "none":
		if r.days != nil || r.at != nil || r.anchor != nil || deadline != 0 {
			return nil
		}
		p.State = "unlimited"
	case "fixed":
		if r.days != nil || r.anchor != nil || r.at == nil || deadline < 1 || r.at.Unix() != deadline {
			return nil
		}
	case "duration_days":
		if r.days == nil || *r.days < 1 || *r.days > 3650 || r.at != nil || r.anchor == nil || r.anchor.Unix() < 0 || r.anchor.Unix() > maxUnix-*r.days*86400 || r.anchor.Unix()+*r.days*86400 != deadline {
			return nil
		}
	case "first_connection":
		if r.days == nil || *r.days < 1 || *r.days > 3650 || r.at != nil || r.anchor != nil || deadline != 0 {
			return nil
		}
		if p.FirstObservedAt == nil {
			p.State = "waiting_first_use"
			return p
		}
		if p.FirstObservedAt.Unix() > maxUnix-*r.days*86400 {
			return nil
		}
		deadline = p.FirstObservedAt.Unix() + *r.days*86400
	default:
		return nil
	}
	if deadline > 0 {
		t := time.Unix(deadline, 0).UTC()
		p.EffectiveExpiresAt = &t
	}
	return p
}

func (s *Service) ProjectUsers(ctx context.Context, hash [32]byte, ids []int64) (map[int64]UserProjection, error) {
	if e := s.ready(ctx, hash); e != nil {
		return nil, e
	}
	if len(ids) > 200 {
		return nil, ErrInvalid
	}
	seen := map[int64]bool{}
	for _, id := range ids {
		if !publicID(id) || seen[id] {
			return nil, ErrInvalid
		}
		seen[id] = true
	}
	out := make(map[int64]UserProjection, len(ids))
	resources := make(map[int64]string, len(ids))
	localExpected := make(map[int64]bool, len(ids))
	e := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, e := s.actorTx(ctx, tx, hash)
		if e != nil {
			return e
		}
		if actor.Role == "reseller" && len(ids) > 0 {
			var count int
			if e = tx.QueryRow(ctx, `SELECT count(*) FROM user_accounts WHERE owner_id=$1 AND id=ANY($2::bigint[])`, actor.ID, ids).Scan(&count); e != nil {
				return e
			}
			if count != len(ids) {
				return ErrNotFound
			}
		}
		if len(ids) == 0 {
			return nil
		}
		nodeFirst := map[string]int64{}
		firstRows, e := tx.Query(ctx, `SELECT resource_id::text, COALESCE(NULLIF(policy->>'node_first_unix','')::bigint,0) FROM user_accounts WHERE id=ANY($1::bigint[])`, ids)
		if e != nil {
			return e
		}
		for firstRows.Next() {
			var resource string
			var seen int64
			if e = firstRows.Scan(&resource, &seen); e != nil {
				firstRows.Close()
				return e
			}
			if seen > 0 {
				nodeFirst[resource] = seen
			}
		}
		e = firstRows.Err()
		firstRows.Close()
		if e != nil {
			return e
		}
		rows, e := tx.Query(ctx, `WITH selected AS MATERIALIZED(SELECT id,resource_id,revision,deleted,policy FROM user_accounts WHERE id=ANY($1::bigint[])),a AS(
 SELECT l.user_id,count(*) AS registrations,bool_and(l.baseline_sequence=1 AND l.baseline_upload_bytes=0 AND l.baseline_download_bytes=0 AND NOT l.baseline_terminal) AS valid,
 sum(l.upload_bytes-l.baseline_upload_bytes) AS up,sum(l.download_bytes-l.baseline_download_bytes) AS down,max(l.updated_at) AS at
 FROM accounting_lifetimes l JOIN selected s ON s.resource_id=l.user_id WHERE l.protocol='wireguard' GROUP BY l.user_id)
 SELECT s.id, CASE WHEN ((COALESCE(a.registrations,0)>0 AND a.valid AND a.up+COALESCE(t.folded_upload_bytes,0)=t.upload_bytes AND a.down+COALESCE(t.folded_download_bytes,0)=t.download_bytes) OR (COALESCE(a.registrations,0)=0 AND COALESCE(t.folded_upload_bytes,0)=t.upload_bytes AND COALESCE(t.folded_download_bytes,0)=t.download_bytes)) THEN COALESCE(ut.upload_bytes,0) END,
 CASE WHEN ((COALESCE(a.registrations,0)>0 AND a.valid AND a.up+COALESCE(t.folded_upload_bytes,0)=t.upload_bytes AND a.down+COALESCE(t.folded_download_bytes,0)=t.download_bytes) OR (COALESCE(a.registrations,0)=0 AND COALESCE(t.folded_upload_bytes,0)=t.upload_bytes AND COALESCE(t.folded_download_bytes,0)=t.download_bytes)) THEN COALESCE(ut.download_bytes,0) END,
 CASE WHEN ((COALESCE(a.registrations,0)>0 AND a.valid AND a.up+COALESCE(t.folded_upload_bytes,0)=t.upload_bytes AND a.down+COALESCE(t.folded_download_bytes,0)=t.download_bytes) OR (COALESCE(a.registrations,0)=0 AND COALESCE(t.folded_upload_bytes,0)=t.upload_bytes AND COALESCE(t.folded_download_bytes,0)=t.download_bytes)) THEN a.at END,
 bp.cutoff_upload_bytes,bp.cutoff_download_bytes,bp.late_upload_bytes,bp.late_download_bytes,
 s.revision,s.deleted,d.account_revision,d.expiry_mode,d.expiry_days,d.expiry_at,d.duration_anchor,d.deadline_unix,m.meter_epoch::text,m.first_observed_unix,
 COALESCE(d.expiry_mode IS NOT DISTINCT FROM s.policy->>'expiry_type'
 AND COALESCE(to_jsonb(d.expiry_days),'null'::jsonb) IS NOT DISTINCT FROM s.policy->'expiry_days'
 AND (d.expiry_at IS NULL) IS NOT DISTINCT FROM ((s.policy->>'expiry_at') IS NULL)
 AND (d.expiry_at IS NULL OR d.expiry_at=(s.policy->>'expiry_at')::timestamptz),false),
 EXISTS(SELECT 1 FROM wireguard_accounting_gaps g WHERE g.user_id=s.resource_id AND g.status='unresolved'),
 s.resource_id::text, COALESCE(ot.upload_bytes,0), COALESCE(ot.download_bytes,0),
 ut.upload_bytes, ut.download_bytes, lp.upload_bytes IS NOT NULL,
 EXISTS(SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id WHERE g.resource_id=s.resource_id AND l.is_main)
 FROM selected s LEFT JOIN a ON a.user_id=s.resource_id LEFT JOIN accounting_protocol_totals t ON t.user_id=s.resource_id AND t.protocol='wireguard'
 LEFT JOIN accounting_user_totals ut ON ut.user_id=s.resource_id
 LEFT JOIN accounting_protocol_totals ot ON ot.user_id=s.resource_id AND ot.protocol='openvpn'
 LEFT JOIN accounting_protocol_totals lp ON lp.user_id=s.resource_id AND lp.protocol='l2tp'
 LEFT JOIN accounting_billing_periods bp ON bp.user_id=s.resource_id AND bp.closed_at IS NULL
 LEFT JOIN wireguard_user_policy_intents d ON d.user_id=s.resource_id LEFT JOIN wireguard_user_meters m ON m.user_id=s.resource_id ORDER BY s.id`, ids)
		if e != nil {
			return e
		}
		for rows.Next() {
			var id, storedUp, storedDown int64
			var resource string
			var deleted, gap, l2tpRecorded, expectsLocal bool
			var userUp, userDown *int64
			var cutUp, cutDown, lateUp, lateDown *int64
			var policy policyProjectionRow
			v := UserProjection{Usage: WireGuardUsage{State: "unknown"}, Sync: []WireGuardSync{}}
			if e = rows.Scan(&id, &v.Usage.UploadBytes, &v.Usage.DownloadBytes, &v.Usage.AccountedAt, &cutUp, &cutDown, &lateUp, &lateDown, &v.AccountRevision, &deleted, &policy.revision, &policy.mode, &policy.days, &policy.at, &policy.anchor, &policy.deadline, &policy.epoch, &policy.first, &policy.matches, &gap, &resource, &storedUp, &storedDown, &userUp, &userDown, &l2tpRecorded, &expectsLocal); e != nil {
				rows.Close()
				return e
			}
			observeNodeFirst(&policy, nodeFirst[resource])
			v.Policy = projectWireGuardPolicy(v.AccountRevision, deleted, policy)
			if !seen[id] {
				rows.Close()
				return ErrStorage
			}
			livePeek := s.openVPNLiveCredit(resource)
			openvpnVisible := livePeek.UploadBytes > 0 || livePeek.DownloadBytes > 0 || storedUp > 0 || storedDown > 0
			if (v.Usage.UploadBytes == nil || v.Usage.DownloadBytes == nil || v.Usage.AccountedAt == nil) && (l2tpRecorded && userUp != nil && userDown != nil && *userUp >= 0 && *userDown >= 0 || openvpnVisible) {
				now := time.Now().UTC()
				shownUserUp, shownUserDown := int64(0), int64(0)
				if userUp != nil && userDown != nil && *userUp >= 0 && *userDown >= 0 {
					shownUserUp, shownUserDown = *userUp, *userDown
				}
				v.Usage.UploadBytes = &shownUserUp
				v.Usage.DownloadBytes = &shownUserDown
				v.Usage.AccountedAt = &now
			}
			if v.Usage.UploadBytes != nil && v.Usage.DownloadBytes != nil && v.Usage.AccountedAt != nil && *v.Usage.UploadBytes >= 0 && *v.Usage.DownloadBytes >= 0 {
				up, down, ok := s.periodVolume(resource, *v.Usage.UploadBytes, *v.Usage.DownloadBytes, storedUp, storedDown, cutUp, cutDown, lateUp, lateDown)
				if !ok {
					v.Usage = WireGuardUsage{State: "unknown"}
				} else {
					shownUp, shownDown := up, down
					v.Usage.UploadBytes = &shownUp
					v.Usage.DownloadBytes = &shownDown
					v.Usage.State = "accounted"
					if gap {
						v.Usage.State = "accounting_gap"
					}
				}
			} else {
				v.Usage = WireGuardUsage{State: "unknown"}
			}
			out[id] = v
			resources[id] = resource
			localExpected[id] = expectsLocal
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		for id, resource := range resources {
			v := out[id]
			localIncomplete := localExpected[id] && (v.Usage.State == "unknown" || v.Usage.UploadBytes == nil || v.Usage.DownloadBytes == nil)
			next, err := s.addRemoteUsageChecked(ctx, tx, resource, s.addOcserv(v, resource), localIncomplete)
			if err != nil {
				return err
			}
			out[id] = next
		}
		if len(out) != len(ids) {
			return ErrNotFound
		}
		rows, e = tx.Query(ctx, `SELECT u.id,l.id,CASE WHEN EXISTS(SELECT 1 FROM wireguard_native_epoch_losses e WHERE e.node_id=p.node_id AND e.resource_id=p.resource_id AND e.generation=p.generation) THEN 'closed_after_epoch_loss'
 WHEN c.state='dead' THEN 'failed' WHEN c.state='superseded' AND p.state='pending' THEN 'failed' ELSE p.state END,p.generation,p.revision,
 CASE WHEN NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_losses e WHERE e.node_id=p.node_id AND e.resource_id=p.resource_id AND e.generation=p.generation) AND c.state='applied' AND c.completed_lease_token IS NOT NULL AND c.finished_at IS NOT NULL AND r.command_id=c.id AND r.digest=c.digest THEN c.finished_at END,
 CASE WHEN c.state='dead' AND NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_losses e WHERE e.node_id=p.node_id AND e.resource_id=p.resource_id AND e.generation=p.generation) THEN c.id::text END
 FROM user_accounts u JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.is_current
 JOIN user_locations l ON l.node_id=b.node_id JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
 JOIN sync_commands c ON c.id=p.command_id AND c.node_id=p.node_id AND c.resource_id=p.resource_id AND c.generation=p.generation AND c.revision=p.revision
 JOIN sync_resources r ON r.node_id=p.node_id AND r.resource_id=p.resource_id
 WHERE u.id=ANY($1::bigint[]) ORDER BY u.id,l.id`, ids)
		if e != nil {
			return e
		}
		type deadSync struct {
			id    int64
			index int
		}
		dead := map[string][]deadSync{}
		var deadIDs []string
		defer rows.Close()
		for rows.Next() {
			var id int64
			var v WireGuardSync
			var deadCommand *string
			if e = rows.Scan(&id, &v.NodeID, &v.State, &v.Generation, &v.DesiredRevision, &v.AcknowledgedAt, &deadCommand); e != nil {
				return e
			}
			p, ok := out[id]
			if !ok || !publicID(v.NodeID) || v.Generation < 1 || v.DesiredRevision < 1 || len(p.Sync) >= 50 {
				return ErrStorage
			}
			if v.State == "active" {
				if v.AcknowledgedAt == nil {
					v.State = "unknown"
				} else {
					v.State = "configured"
				}
			}
			if deadCommand != nil {
				if _, seen := dead[*deadCommand]; !seen {
					deadIDs = append(deadIDs, *deadCommand)
				}
				dead[*deadCommand] = append(dead[*deadCommand], deadSync{id: id, index: len(p.Sync)})
			}
			p.Sync = append(p.Sync, v)
			out[id] = p
		}
		if e = rows.Err(); e != nil {
			return e
		}
		rows.Close()
		if len(deadIDs) > 0 {
			retry, e := tx.Query(ctx, `SELECT DISTINCT command_id::text FROM wireguard_initial_retry_targets WHERE retryable AND command_id=ANY($1::uuid[])`, deadIDs)
			if e != nil {
				return e
			}
			defer retry.Close()
			for retry.Next() {
				var command string
				if e = retry.Scan(&command); e != nil {
					return e
				}
				for _, at := range dead[command] {
					out[at.id].Sync[at.index].State = "create_failed"
				}
			}
			if e = retry.Err(); e != nil {
				return e
			}
		}
		return ctx.Err()
	})
	if e != nil {
		return nil, serviceError(ctx, e)
	}
	return out, nil
}

func (s *Service) addOcserv(v UserProjection, resource string) UserProjection {
	cisco := s.ocservLiveCredit(resource)
	if cisco.UploadBytes == 0 && cisco.DownloadBytes == 0 {
		return v
	}
	if v.Usage.UploadBytes == nil || v.Usage.DownloadBytes == nil || v.Usage.State == "unknown" {
		up, down := cisco.UploadBytes, cisco.DownloadBytes
		now := time.Now().UTC()
		v.Usage = WireGuardUsage{State: "accounted", UploadBytes: &up, DownloadBytes: &down, AccountedAt: &now}
		return v
	}
	up := *v.Usage.UploadBytes + cisco.UploadBytes
	down := *v.Usage.DownloadBytes + cisco.DownloadBytes
	v.Usage.UploadBytes = &up
	v.Usage.DownloadBytes = &down
	return v
}

func (s *Service) addRemoteUsageChecked(ctx context.Context, tx interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, resource string, v UserProjection, localIncomplete bool) (UserProjection, error) {
	var up, down int64
	var established bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0))),0)::bigint, COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))),0)::bigint, COUNT(*) > 0 OR EXISTS(SELECT 1 FROM remote_usage_baselines b WHERE b.user_id=$1::uuid) FROM remote_usage r JOIN user_accounts u ON u.resource_id=$1::uuid AND NOT u.deleted AND (r.owner_id=u.resource_id OR (r.owner_id IS NULL AND r.username=u.username)) LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id`, resource).Scan(&up, &down, &established); err != nil {
		return UserProjection{}, err
	}
	return mergeRemoteContribution(v, up, down, established, localIncomplete, time.Now().UTC()), nil
}

func mergeRemoteContribution(v UserProjection, up, down int64, established, localIncomplete bool, now time.Time) UserProjection {
	if !established {
		return v
	}
	if localIncomplete || up < 0 || down < 0 {
		v.Usage = WireGuardUsage{State: "unknown"}
		return v
	}
	if up == 0 && down == 0 {
		if v.Usage.UploadBytes == nil || v.Usage.DownloadBytes == nil || v.Usage.State == "unknown" {
			v.Usage = WireGuardUsage{State: "accounted", UploadBytes: &up, DownloadBytes: &down, AccountedAt: &now}
		}
		return v
	}
	return mergeRemoteUsage(v, up, down, now)
}

func mergeRemoteUsage(v UserProjection, up, down int64, now time.Time) UserProjection {
	if up == 0 && down == 0 {
		return v
	}
	if v.Usage.UploadBytes == nil || v.Usage.DownloadBytes == nil || v.Usage.State == "unknown" {
		v.Usage = WireGuardUsage{State: "accounted", UploadBytes: &up, DownloadBytes: &down, AccountedAt: &now}
		return v
	}
	if *v.Usage.UploadBytes > math.MaxInt64-up || *v.Usage.DownloadBytes > math.MaxInt64-down {
		v.Usage = WireGuardUsage{State: "unknown"}
		return v
	}
	sumUp := *v.Usage.UploadBytes + up
	sumDown := *v.Usage.DownloadBytes + down
	v.Usage.UploadBytes = &sumUp
	v.Usage.DownloadBytes = &sumDown
	if v.Usage.State == "" {
		v.Usage.State = "accounted"
	}
	return v
}

func observeNodeFirst(row *policyProjectionRow, nodeFirst int64) {
	if row != nil && nodeFirst > 0 {
		row.nodeFirst = nodeFirst
	}
}

func (s *Service) periodVolume(resource string, upload, download, storedUp, storedDown int64, cutUp, cutDown, lateUp, lateDown *int64) (int64, int64, bool) {
	live := s.openVPNLiveCredit(resource)
	up, down, err := sharedVolume(upload, download, storedUp, storedDown, live.UploadBytes, live.DownloadBytes)
	if err != nil {
		return 0, 0, false
	}
	return projectPeriodUsage(up, down, cutUp, cutDown, lateUp, lateDown)
}

func projectPeriodUsage(totalUp, totalDown int64, cutUp, cutDown, lateUp, lateDown *int64) (int64, int64, bool) {
	if cutUp == nil && cutDown == nil && lateUp == nil && lateDown == nil {
		return totalUp, totalDown, true
	}
	if cutUp == nil || cutDown == nil || lateUp == nil || lateDown == nil || *cutUp < 0 || *cutDown < 0 || *lateUp < 0 || *lateDown < 0 || *cutUp > math.MaxInt64-*lateUp || *cutDown > math.MaxInt64-*lateDown {
		return 0, 0, false
	}
	period, err := accounting.PeriodUsage(accounting.Credit{UploadBytes: totalUp, DownloadBytes: totalDown}, accounting.Credit{UploadBytes: *cutUp + *lateUp, DownloadBytes: *cutDown + *lateDown})
	if err != nil {
		return 0, 0, false
	}
	return period.UploadBytes, period.DownloadBytes, true
}
