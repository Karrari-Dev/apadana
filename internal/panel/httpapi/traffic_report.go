package httpapi

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var errTrafficRange = errors.New("traffic total is out of range")

const trafficLocalRX = `CASE
 WHEN ut.download_bytes IS NULL THEN 0
 WHEN bp.user_id IS NULL THEN ut.download_bytes
 WHEN bp.cutoff_download_bytes > ut.download_bytes OR bp.late_download_bytes > ut.download_bytes - bp.cutoff_download_bytes THEN 0
 ELSE ut.download_bytes - bp.cutoff_download_bytes - bp.late_download_bytes
END`

const trafficLocalTX = `CASE
 WHEN ut.upload_bytes IS NULL THEN 0
 WHEN bp.user_id IS NULL THEN ut.upload_bytes
 WHEN bp.cutoff_upload_bytes > ut.upload_bytes OR bp.late_upload_bytes > ut.upload_bytes - bp.cutoff_upload_bytes THEN 0
 ELSE ut.upload_bytes - bp.cutoff_upload_bytes - bp.late_upload_bytes
END`

const trafficAccountedFrom = `FROM user_accounts u
LEFT JOIN accounting_user_totals ut ON ut.user_id=u.resource_id
LEFT JOIN accounting_billing_periods bp ON bp.user_id=u.resource_id AND bp.closed_at IS NULL
LEFT JOIN LATERAL (
 SELECT SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0)))::bigint AS down,
        SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0)))::bigint AS up
 FROM (
  SELECT node_id, download_bytes, upload_bytes FROM remote_usage WHERE owner_id=u.resource_id
  UNION ALL
  SELECT node_id, download_bytes, upload_bytes FROM remote_usage WHERE owner_id IS NULL AND username=u.username
 ) r
 LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id
) rem ON true
WHERE u.owner_id=$1 AND NOT u.deleted`

const trafficVisibleSQL = `SELECT COALESCE(SUM((` + trafficLocalRX + ` + COALESCE(rem.down,0))::bigint),0), COALESCE(SUM((` + trafficLocalTX + ` + COALESCE(rem.up,0))::bigint),0)
` + trafficAccountedFrom

const trafficTopUsersSQL = `SELECT id, username, rx, tx FROM (
 SELECT u.id, u.username, (` + trafficLocalRX + ` + COALESCE(rem.down,0))::bigint AS rx, (` + trafficLocalTX + ` + COALESCE(rem.up,0))::bigint AS tx
 ` + trafficAccountedFrom + `
) ranked WHERE rx>0 OR tx>0 ORDER BY rx+tx DESC, id LIMIT 8`

func (h *trafficHandler) queryer() trafficQueryer {
	if h.read != nil {
		return h.read
	}
	return h.pool
}

func (h *trafficHandler) report(ctx context.Context, owner int64, analytics bool, span string, panelHistory bool) (trafficAnalytics, error) {
	if h == nil || h.pool == nil {
		return trafficAnalytics{}, errTrafficRange
	}
	scoped := *h
	if h.usage != nil {
		scoped.usage = trafficProtocolSnapshot(h.usage.ProtocolUsage())
	}
	tx, err := h.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return trafficAnalytics{}, err
	}
	defer tx.Rollback(ctx)
	scoped.read = tx
	return scoped.reportSnapshot(ctx, owner, analytics, span, panelHistory)
}

func (h *trafficHandler) reportSnapshot(ctx context.Context, owner int64, analytics bool, span string, panelHistory bool) (trafficAnalytics, error) {
	out := trafficAnalytics{
		Summary:    trafficSummary{LiveByProtocol: []trafficProtocol{}},
		Series:     []trafficPoint{},
		TopUsers:   []trafficRank{},
		TopNodes:   []trafficRank{},
		ByProtocol: []trafficProtocol{},
	}
	err := h.queryer().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE active) FROM user_accounts WHERE NOT deleted AND owner_id=$1`, owner).Scan(&out.Summary.TotalUsers, &out.Summary.ActiveUsers)
	if err != nil {
		return out, err
	}
	today := utcDay(time.Now())
	if analytics && panelHistory {
		if err = h.loadPanelHistory(ctx, &out, span, today); err != nil {
			return out, err
		}
	}
	if out.Summary.TotalUsers == 0 {
		return out, nil
	}
	var rx, tx int64
	if err = h.queryer().QueryRow(ctx, trafficVisibleSQL, owner).Scan(&rx, &tx); err != nil {
		return out, err
	}
	if rx < 0 || tx < 0 {
		return out, errTrafficRange
	}
	pending := map[string]trafficPair{}
	if err = h.ownerProtocolUsage(ctx, owner, pending); err != nil {
		return out, err
	}
	pendingTotal, err := protocolUsageSum(pending)
	if err != nil {
		return out, err
	}
	visible, err := addTrafficPair(trafficPair{rx: rx, tx: tx}, pendingTotal)
	if err != nil {
		return out, err
	}
	rx, tx = visible.rx, visible.tx
	out.Summary.TotalRX = rx
	out.Summary.TotalTX = tx
	if out.Summary.TotalBytes, err = addTraffic(rx, tx); err != nil {
		return out, err
	}
	start := monthStart(today)
	if analytics {
		if series := seriesStart(span, today); series.Before(start) {
			start = series
		}
	}
	days, err := h.dayTotals(ctx, owner, nil, start, today)
	if err != nil {
		return out, err
	}
	if out.PeriodTotals != nil {
		pair, err := sumDays(days, seriesStart(span, today), today)
		if err != nil {
			return out, err
		}
		if out.PeriodTotals.CurrentAccounts, err = trafficVolumeFromPair(pair); err != nil {
			return out, err
		}
	}
	if err = addPendingToToday(days, today, pendingTotal); err != nil {
		return out, err
	}
	todayTotal, err := sumDays(days, today, today)
	if err != nil {
		return out, err
	}
	out.Summary.TrafficTodayDown, out.Summary.TrafficTodayUp = todayTotal.rx, todayTotal.tx
	if out.Summary.TrafficToday, err = addTraffic(todayTotal.rx, todayTotal.tx); err != nil {
		return out, err
	}
	monthTotal, err := sumDays(days, monthStart(today), today)
	if err != nil {
		return out, err
	}
	if out.Summary.TrafficMonth, err = addTraffic(monthTotal.rx, monthTotal.tx); err != nil {
		return out, err
	}
	if analytics {
		if out.Series, err = buildSeries(span, today, days); err != nil {
			return out, err
		}

		if out.TopUsers, err = h.topUsers(ctx, owner); err != nil {
			return out, err
		}
		if out.TopNodes, err = h.topNodes(ctx, owner); err != nil {
			return out, err
		}
		if out.ByProtocol, err = h.protocolTotals(ctx, owner, nil, pending); err != nil {
			return out, err
		}
		missing, err := unattributedTraffic(visible, out.ByProtocol)
		if err != nil {
			return out, err
		}
		out.UnattributedRX, out.UnattributedTX = missing.rx, missing.tx
	}
	count, bytes, by, err := h.liveUsage(ctx, owner)
	if err != nil {
		return out, err
	}
	out.Summary.TotalActiveSessions = count
	out.Summary.LiveSessionBytes = bytes
	out.Summary.LiveByProtocol = by
	return out, nil
}

func (h *trafficHandler) dayTotals(ctx context.Context, owner int64, resource *string, start, end time.Time) (map[string]trafficPair, error) {
	rows, err := h.queryer().Query(ctx, `SELECT d.bucket_date, COALESCE(SUM(d.rx_bytes)::bigint,0), COALESCE(SUM(d.tx_bytes)::bigint,0)
 FROM accounting_traffic_days d JOIN user_accounts u ON u.resource_id=d.user_id
 WHERE u.owner_id=$1 AND NOT u.deleted AND d.bucket_date>=$2 AND d.bucket_date<=$3 AND ($4::uuid IS NULL OR u.resource_id=$4)
 GROUP BY d.bucket_date`, owner, start, end, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]trafficPair{}
	for rows.Next() {
		var day time.Time
		var rx, tx int64
		if err = rows.Scan(&day, &rx, &tx); err != nil {
			return nil, err
		}
		if rx < 0 || tx < 0 {
			return nil, errTrafficRange
		}
		out[dateKey(day)] = trafficPair{rx: rx, tx: tx}
	}
	return out, rows.Err()
}

func (h *trafficHandler) topUsers(ctx context.Context, owner int64) ([]trafficRank, error) {
	rows, err := h.queryer().Query(ctx, trafficTopUsersSQL, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []trafficRank{}
	for rows.Next() {
		var row trafficRank
		if err = rows.Scan(&row.ID, &row.Label, &row.RX, &row.TX); err != nil {
			return nil, err
		}
		if row.RX < 0 || row.TX < 0 {
			return nil, errTrafficRange
		}
		if row.Total, err = addTraffic(row.RX, row.TX); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (h *trafficHandler) topNodes(ctx context.Context, owner int64) ([]trafficRank, error) {
	local, err := h.localUsage(ctx, owner)
	if err != nil {
		return nil, err
	}
	parts, err := h.nodeParts(ctx, `SELECT u.resource_id::text, loc.id, loc.name,
 COALESCE(SUM(l.download_bytes-l.baseline_download_bytes)::bigint,0), COALESCE(SUM(l.upload_bytes-l.baseline_upload_bytes)::bigint,0)
 FROM accounting_lifetimes l
 JOIN user_accounts u ON u.resource_id=l.user_id AND u.owner_id=$1 AND NOT u.deleted
 JOIN user_locations loc ON loc.node_id=l.node_id
 GROUP BY u.resource_id, loc.id, loc.name`, owner)
	if err != nil {
		return nil, err
	}
	remote, err := h.nodeParts(ctx, `SELECT u.resource_id::text, loc.id, loc.name,
 COALESCE(SUM(GREATEST(0,r.download_bytes-COALESCE(b.download_bytes,0)))::bigint,0),
 COALESCE(SUM(GREATEST(0,r.upload_bytes-COALESCE(b.upload_bytes,0)))::bigint,0)
 FROM remote_usage r
 JOIN user_accounts u ON u.owner_id=$1 AND NOT u.deleted AND (r.owner_id=u.resource_id OR (r.owner_id IS NULL AND r.username=u.username))
 JOIN user_locations loc ON loc.id=r.node_id
 LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id
 GROUP BY u.resource_id, loc.id, loc.name`, owner)
	if err != nil {
		return nil, err
	}
	var mainID int64 = 1
	mainLabel := "server"
	if err = h.queryer().QueryRow(ctx, `SELECT id, name FROM user_locations WHERE is_main LIMIT 1`).Scan(&mainID, &mainLabel); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err != nil {
		mainID = 1
		mainLabel = "server"
	}
	return assignNodeTraffic(local, parts, remote, mainID, mainLabel)
}

func (h *trafficHandler) localUsage(ctx context.Context, owner int64) (map[string]trafficPair, error) {
	rows, err := h.queryer().Query(ctx, `SELECT u.resource_id::text, `+trafficLocalRX+`, `+trafficLocalTX+`
 FROM user_accounts u
 LEFT JOIN accounting_user_totals ut ON ut.user_id=u.resource_id
 LEFT JOIN accounting_billing_periods bp ON bp.user_id=u.resource_id AND bp.closed_at IS NULL
 WHERE u.owner_id=$1 AND NOT u.deleted AND ut.user_id IS NOT NULL`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]trafficPair{}
	for rows.Next() {
		var resource string
		var rx, tx int64
		if err = rows.Scan(&resource, &rx, &tx); err != nil {
			return nil, err
		}
		if rx < 0 || tx < 0 {
			return nil, errTrafficRange
		}
		if rx == 0 && tx == 0 {
			continue
		}
		out[resource] = trafficPair{rx: rx, tx: tx}
	}
	return out, rows.Err()
}

func (h *trafficHandler) nodeParts(ctx context.Context, query string, owner int64) (map[string][]trafficNodePart, error) {
	rows, err := h.queryer().Query(ctx, query, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]trafficNodePart{}
	for rows.Next() {
		var resource, label string
		var id, rx, tx int64
		if err = rows.Scan(&resource, &id, &label, &rx, &tx); err != nil {
			return nil, err
		}
		if rx < 0 || tx < 0 {
			return nil, errTrafficRange
		}
		out[resource] = append(out[resource], trafficNodePart{id: id, label: label, rx: rx, tx: tx})
	}
	return out, rows.Err()
}

const trafficProtocolUsageSQL = `WITH owned AS (
 SELECT resource_id FROM user_accounts WHERE owner_id=$1 AND NOT deleted AND ($2::uuid IS NULL OR resource_id=$2)
), attributed AS (
 SELECT p.protocol,
        GREATEST(0,p.download_bytes-COALESCE(b.cutoff_download_bytes,0)-COALESCE(b.late_download_bytes,0)) AS down,
        GREATEST(0,p.upload_bytes-COALESCE(b.cutoff_upload_bytes,0)-COALESCE(b.late_upload_bytes,0)) AS up
 FROM accounting_protocol_totals p JOIN owned u ON u.resource_id=p.user_id
 LEFT JOIN accounting_billing_periods bp ON bp.user_id=p.user_id AND bp.closed_at IS NULL
 LEFT JOIN accounting_protocol_periods b ON b.period_id=bp.period_id AND b.protocol=p.protocol
 UNION ALL
 SELECT r.protocol,r.download_bytes-r.base_download_bytes,r.upload_bytes-r.base_upload_bytes
 FROM remote_usage_protocols r JOIN owned u ON u.resource_id=r.user_id
)
SELECT protocol,SUM(down)::bigint,SUM(up)::bigint FROM attributed GROUP BY protocol`

func (h *trafficHandler) protocolTotals(ctx context.Context, owner int64, resource *string, pending map[string]trafficPair) ([]trafficProtocol, error) {
	rows, err := h.queryer().Query(ctx, trafficProtocolUsageSQL, owner, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	raw := map[string]trafficPair{}
	for rows.Next() {
		var name string
		var pair trafficPair
		if err = rows.Scan(&name, &pair.rx, &pair.tx); err != nil {
			return nil, err
		}
		raw[name] = pair
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for name, provisional := range pending {
		next, err := addTrafficPair(raw[name], provisional)
		if err != nil {
			return nil, err
		}
		raw[name] = next
	}
	return allTrafficProtocols(raw)
}

func addTrafficPair(a, b trafficPair) (trafficPair, error) {
	rx, err := addTraffic(a.rx, b.rx)
	if err != nil {
		return trafficPair{}, err
	}
	tx, err := addTraffic(a.tx, b.tx)
	if err != nil {
		return trafficPair{}, err
	}
	return trafficPair{rx: rx, tx: tx}, nil
}

func protocolUsageSum(raw map[string]trafficPair) (trafficPair, error) {
	var sum trafficPair
	for _, pair := range raw {
		var err error
		sum, err = addTrafficPair(sum, pair)
		if err != nil {
			return trafficPair{}, err
		}
	}
	return sum, nil
}

func addPendingToToday(days map[string]trafficPair, today time.Time, pending trafficPair) error {
	if pending == (trafficPair{}) {
		return nil
	}
	key := dateKey(today)
	next, err := addTrafficPair(days[key], pending)
	if err != nil {
		return err
	}
	days[key] = next
	return nil
}

func unattributedTraffic(total trafficPair, by []trafficProtocol) (trafficPair, error) {
	var known trafficPair
	for _, item := range by {
		var err error
		known, err = addTrafficPair(known, trafficPair{rx: item.RX, tx: item.TX})
		if err != nil {
			return trafficPair{}, err
		}
	}
	return trafficPair{rx: max(total.rx-known.rx, 0), tx: max(total.tx-known.tx, 0)}, nil
}

func (h *trafficHandler) liveUsage(ctx context.Context, owner int64) (int64, int64, []trafficProtocol, error) {
	empty := []trafficProtocol{}
	rows := observedSessions(h.live)
	if len(rows) == 0 {
		return 0, 0, empty, nil
	}
	seen := map[string]struct{}{}
	subjects := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Subject == "" {
			continue
		}
		if _, ok := seen[row.Subject]; ok {
			continue
		}
		seen[row.Subject] = struct{}{}
		subjects = append(subjects, row.Subject)
	}
	if len(subjects) == 0 {
		return 0, 0, empty, nil
	}
	found, err := h.queryer().Query(ctx, `SELECT username, resource_id::text FROM user_accounts WHERE owner_id=$1 AND NOT deleted AND (username = ANY($2::text[]) OR resource_id::text = ANY($2::text[]))`, owner, subjects)
	if err != nil {
		return 0, 0, nil, err
	}
	defer found.Close()
	allowed := map[string]struct{}{}
	for found.Next() {
		var name, resource string
		if err = found.Scan(&name, &resource); err != nil {
			return 0, 0, nil, err
		}
		allowed[name] = struct{}{}
		allowed[resource] = struct{}{}
	}
	if err = found.Err(); err != nil {
		return 0, 0, nil, err
	}
	return liveTraffic(rows, allowed)
}
