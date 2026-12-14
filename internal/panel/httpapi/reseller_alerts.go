package httpapi

import (
	"context"
	"encoding/json"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

const resellerAlertDays = 7
const resellerAlertPercent = 10
const resellerAlertLimit = 20

type resellerAlert struct {
	ID        int64      `json:"id"`
	Username  string     `json:"username"`
	Reasons   []string   `json:"reasons"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Remaining *int64     `json:"remaining_bytes,omitempty"`
}

type resellerAlertsReport struct {
	Users                     []resellerAlert `json:"users"`
	ExpiresWithinDays         int             `json:"expires_within_days"`
	RemainingPercentThreshold int             `json:"remaining_percent_threshold"`
}

type resellerPendingCredit struct {
	Resource string `json:"resource_id"`
	RX       int64  `json:"rx_bytes"`
	TX       int64  `json:"tx_bytes"`
}

const resellerAlertSQL = `WITH pending AS (
 SELECT * FROM jsonb_to_recordset($2::jsonb) AS p(resource_id uuid, rx_bytes bigint, tx_bytes bigint)
), accounts AS (
 SELECT u.id, u.username, ` + users.AccountDeadlineSQL + ` AS deadline,
 CASE WHEN (u.policy->>'volume_bytes') ~ '^[0-9]{1,19}$' THEN (u.policy->>'volume_bytes')::numeric END AS quota,
 (` + trafficLocalRX + `)::numeric + (` + trafficLocalTX + `)::numeric +
 COALESCE(rem.down,0)::numeric + COALESCE(rem.up,0)::numeric + COALESCE(
   (SELECT p.rx_bytes::numeric+p.tx_bytes::numeric FROM pending p WHERE p.resource_id=u.resource_id), 0
 ) AS used
 ` + trafficAccountedFrom + `
 AND EXISTS(SELECT 1 FROM identity_admins a WHERE a.id=$1 AND a.role='reseller' AND a.enabled)
), active AS (
 SELECT id,username,deadline,quota,
 CASE WHEN quota BETWEEN 1 AND 9223372036854775807 THEN GREATEST(quota-used,0)::bigint END AS remaining,
 deadline BETWEEN $3::bigint+1 AND $4::bigint AS expiring
 FROM accounts WHERE deadline=0 OR deadline>$3
), alerts AS (
 SELECT id,username,deadline,remaining,expiring,
 COALESCE(remaining::numeric*100 <= quota*$5::int,false) AS low
 FROM active
)
SELECT id,username,deadline,remaining,expiring,low
FROM alerts WHERE expiring OR low ORDER BY CASE WHEN expiring THEN deadline END NULLS LAST, remaining NULLS LAST, id LIMIT $6`

func (h *trafficHandler) resellerAlerts(ctx context.Context, owner int64) (resellerAlertsReport, error) {
	out := resellerAlertsReport{Users: []resellerAlert{}, ExpiresWithinDays: resellerAlertDays, RemainingPercentThreshold: resellerAlertPercent}
	if owner < 1 {
		return out, errTrafficRange
	}
	var pending map[string]map[string][2]int64
	if h.usage != nil {
		pending = h.usage.ProtocolUsage()
	}
	tx, err := h.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	packed, err := resellerPendingTraffic(ctx, tx, owner, pending)
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	rows, err := tx.Query(ctx, resellerAlertSQL, owner, packed, now.Unix(), now.AddDate(0, 0, resellerAlertDays).Unix(), resellerAlertPercent, resellerAlertLimit)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item resellerAlert
		var deadline int64
		var expiring, low bool
		if err = rows.Scan(&item.ID, &item.Username, &deadline, &item.Remaining, &expiring, &low); err != nil {
			return out, err
		}
		if deadline > 0 {
			stamp := time.Unix(deadline, 0).UTC()
			item.ExpiresAt = &stamp
		}
		if expiring {
			item.Reasons = append(item.Reasons, "expiring")
		}
		if low {
			item.Reasons = append(item.Reasons, "low_traffic")
		}
		out.Users = append(out.Users, item)
	}
	return out, rows.Err()
}

func resellerPendingTraffic(ctx context.Context, tx pgx.Tx, owner int64, available map[string]map[string][2]int64) ([]byte, error) {
	if len(available) == 0 {
		return []byte("[]"), nil
	}
	ids := make([]string, 0, len(available))
	for resource := range available {
		ids = append(ids, resource)
	}
	rows, err := tx.Query(ctx, `SELECT resource_id::text FROM user_accounts
 WHERE owner_id=$1 AND NOT deleted AND resource_id::text=ANY($2::text[])`, owner, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	credits := []resellerPendingCredit{}
	for rows.Next() {
		var resource string
		if err = rows.Scan(&resource); err != nil {
			return nil, err
		}
		protocols := map[string]trafficPair{}
		if err = addProtocolUsage(protocols, available[resource]); err != nil {
			return nil, err
		}
		total, err := protocolUsageSum(protocols)
		if err != nil {
			return nil, err
		}
		credits = append(credits, resellerPendingCredit{Resource: resource, RX: total.rx, TX: total.tx})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(credits)
}
