package wgservice

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const perUserCandidateSQL = `
WITH live AS (
 SELECT v.user_id, v.upload_bytes, v.download_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid, upload_bytes bigint, download_bytes bigint)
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
 LEFT JOIN LATERAL (SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0))),0) AS up, COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))),0) AS down FROM remote_usage r LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id WHERE (r.owner_id=u.resource_id OR (r.owner_id IS NULL AND r.username=u.username))) remote ON true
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

func candidateRun(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql, live string) ([]int64, time.Duration) {
	t.Helper()
	var ids []int64
	var cursor int64
	runs := 20
	start := time.Now()
	for i := 0; i < runs; i++ {
		ids, cursor = nil, 0
		for {
			rows, err := pool.Query(ctx, sql, live, cursor)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for rows.Next() {
				var id int64
				if err = rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
				cursor = id
				n++
			}
			rows.Close()
			if n < 64 {
				break
			}
		}
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	return ids, time.Since(start) / time.Duration(runs)
}

func TestCandidateQueryGroupsRemoteUsageOnceAndMatchesThePerUserSum(t *testing.T) {
	f := benchDataset(t)
	var live string
	if err := f.pool.QueryRow(f.ctx, `SELECT jsonb_agg(jsonb_build_object('user_id', md5('u'||g)::uuid, 'upload_bytes', 60000000000, 'download_bytes', 0))::text FROM generate_series(5,400,97) g`).Scan(&live); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"without statistics", "after ANALYZE"} {
		if stage == "after ANALYZE" {
			if _, err := f.pool.Exec(f.ctx, `ANALYZE`); err != nil {
				t.Fatal(err)
			}
		}
		for _, body := range []string{"[]", live} {
			old, oldTook := candidateRun(t, f.ctx, f.pool, perUserCandidateSQL, body)
			now, newTook := candidateRun(t, f.ctx, f.pool, accessCandidateSQL, body)
			t.Logf("%s, %d live rows: per-user %v, grouped %v, %d candidates", stage, strings.Count(body, "user_id"), oldTook, newTook, len(now))
			if fmt.Sprint(old) != fmt.Sprint(now) || len(now) < 30 {
				t.Fatalf("%s: per-user %v grouped %v", stage, old, now)
			}
			if stage == "after ANALYZE" && newTook >= oldTook {
				t.Fatalf("grouped query %v is not faster than the per-user query %v", newTook, oldTook)
			}
		}
	}
}
