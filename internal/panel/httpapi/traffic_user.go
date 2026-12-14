package httpapi

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type trafficUserReport struct {
	UserID         int64             `json:"user_id"`
	Username       string            `json:"username"`
	RX             int64             `json:"rx_total_bytes"`
	TX             int64             `json:"tx_total_bytes"`
	Total          int64             `json:"total_bytes"`
	Limit          *int64            `json:"limit_bytes"`
	ByProtocol     []trafficProtocol `json:"by_protocol"`
	Daily          []trafficPoint    `json:"daily"`
	Weekly         []trafficPoint    `json:"weekly"`
	Monthly        []trafficPoint    `json:"monthly"`
	UnattributedRX int64             `json:"unattributed_rx_bytes,omitempty"`
	UnattributedTX int64             `json:"unattributed_tx_bytes,omitempty"`
}

func trafficUserPath(path string) (int64, bool) {
	rest, ok := strings.CutPrefix(path, "/api/v1/traffic/users/")
	if !ok || rest == "" || len(rest) > 18 {
		return 0, false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id < 1 {
		return 0, false
	}
	return id, true
}

func userTrafficReport(id int64, name string, raw map[string]trafficPair) (trafficUserReport, error) {
	out := trafficUserReport{UserID: id, Username: name, Daily: []trafficPoint{}, Weekly: []trafficPoint{}, Monthly: []trafficPoint{}}
	by, err := allTrafficProtocols(raw)
	if err != nil {
		return out, err
	}
	for _, item := range by {
		if out.RX, err = addTraffic(out.RX, item.RX); err != nil {
			return out, err
		}
		if out.TX, err = addTraffic(out.TX, item.TX); err != nil {
			return out, err
		}
	}
	if out.Total, err = addTraffic(out.RX, out.TX); err != nil {
		return out, err
	}
	out.ByProtocol = by
	return out, nil
}

func (h *trafficHandler) userReport(ctx context.Context, owner, id int64) (trafficUserReport, bool, error) {
	if h == nil || h.pool == nil {
		return trafficUserReport{}, false, errTrafficRange
	}
	scoped := *h
	if h.usage != nil {
		scoped.usage = trafficProtocolSnapshot(h.usage.ProtocolUsage())
	}
	tx, err := h.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return trafficUserReport{}, false, err
	}
	defer tx.Rollback(ctx)
	scoped.read = tx
	return scoped.userReportSnapshot(ctx, owner, id)
}

func (h *trafficHandler) userReportSnapshot(ctx context.Context, owner, id int64) (trafficUserReport, bool, error) {
	out := trafficUserReport{UserID: id}
	var resource string
	var total trafficPair
	err := h.queryer().QueryRow(ctx, `SELECT u.username,u.resource_id::text,`+trafficLocalRX+`+COALESCE(rem.down,0),`+trafficLocalTX+`+COALESCE(rem.up,0) `+
		trafficAccountedFrom+` AND u.id=$2`, owner, id).Scan(&out.Username, &resource, &total.rx, &total.tx)
	if errors.Is(err, pgx.ErrNoRows) {
		return trafficUserReport{}, false, nil
	}
	if err != nil {
		return trafficUserReport{}, false, err
	}
	pending := map[string]trafficPair{}
	if err = h.userProtocolUsage(resource, pending); err != nil {
		return trafficUserReport{}, false, err
	}
	pendingTotal, err := protocolUsageSum(pending)
	if err != nil {
		return trafficUserReport{}, false, err
	}
	total, err = addTrafficPair(total, pendingTotal)
	if err != nil {
		return trafficUserReport{}, false, err
	}
	out.RX, out.TX = total.rx, total.tx
	if out.Total, err = addTraffic(total.rx, total.tx); err != nil {
		return trafficUserReport{}, false, err
	}
	if out.ByProtocol, err = h.protocolTotals(ctx, owner, &resource, pending); err != nil {
		return trafficUserReport{}, false, err
	}
	missing, err := unattributedTraffic(total, out.ByProtocol)
	if err != nil {
		return trafficUserReport{}, false, err
	}
	out.UnattributedRX, out.UnattributedTX = missing.rx, missing.tx
	today := utcDay(time.Now())
	days, err := h.dayTotals(ctx, owner, &resource, seriesStart("monthly", today), today)
	if err != nil {
		return trafficUserReport{}, false, err
	}
	if err = addPendingToToday(days, today, pendingTotal); err != nil {
		return trafficUserReport{}, false, err
	}
	if out.Daily, err = buildSeries("daily", today, days); err != nil {
		return trafficUserReport{}, false, err
	}
	if out.Weekly, err = buildSeries("weekly", today, days); err != nil {
		return trafficUserReport{}, false, err
	}
	if out.Monthly, err = buildSeries("monthly", today, days); err != nil {
		return trafficUserReport{}, false, err
	}
	return out, true, nil
}
