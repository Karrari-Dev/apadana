package wgservice

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type accessRow struct {
	userUp, userDown, storedUp, storedDown int64
	cutUp, cutDown, lateUp, lateDown       *int64
	remoteUp, remoteDown                   int64
	intent                                 bool
	deadline, now, meter                   int64
}

type rowQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

const accessRowsSQL = `SELECT q.n,
 COALESCE(ut.upload_bytes,0), COALESCE(ut.download_bytes,0),
 COALESCE(ot.upload_bytes,0), COALESCE(ot.download_bytes,0),
 b.cutoff_upload_bytes, b.cutoff_download_bytes, b.late_upload_bytes, b.late_download_bytes,
 r.up, r.down,
 i.user_id IS NOT NULL, COALESCE(i.deadline_unix,0), extract(epoch from clock_timestamp())::bigint,
 COALESCE(m.first_observed_unix,0)
FROM unnest($1::uuid[]) WITH ORDINALITY AS q(id, n)
LEFT JOIN accounting_user_totals ut ON ut.user_id=q.id
LEFT JOIN accounting_protocol_totals ot ON ot.user_id=q.id AND ot.protocol='openvpn'
LEFT JOIN accounting_billing_periods b ON b.user_id=q.id AND b.closed_at IS NULL
CROSS JOIN LATERAL (SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(rb.upload_bytes,0))),0)::bigint AS up, COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(rb.download_bytes,0))),0)::bigint AS down FROM user_accounts u JOIN LATERAL (SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id=u.resource_id UNION ALL SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id IS NULL AND username=u.username) r ON true LEFT JOIN remote_usage_baselines rb ON rb.user_id=u.resource_id AND rb.node_id=r.node_id WHERE u.resource_id=q.id AND NOT u.deleted) r
LEFT JOIN wireguard_user_policy_intents i ON i.user_id=q.id
LEFT JOIN wireguard_user_meters m ON m.user_id=q.id`

func accessRows(ctx context.Context, q rowQuerier, ids []string) (map[string]accessRow, error) {
	rows, err := q.Query(ctx, accessRowsSQL, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]accessRow, len(ids))
	for rows.Next() {
		var n int64
		var row accessRow
		if err = rows.Scan(&n, &row.userUp, &row.userDown, &row.storedUp, &row.storedDown, &row.cutUp, &row.cutDown, &row.lateUp, &row.lateDown, &row.remoteUp, &row.remoteDown, &row.intent, &row.deadline, &row.now, &row.meter); err != nil {
			return nil, err
		}
		if n < 1 || n > int64(len(ids)) {
			return nil, ErrStorage
		}
		out[ids[n-1]] = row
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
