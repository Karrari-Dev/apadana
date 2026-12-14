package httpapi

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

func (h *trafficHandler) resellerSeries(ctx context.Context, owner int64) ([]trafficPoint, error) {
	scoped := *h
	if h.usage != nil {
		scoped.usage = trafficProtocolSnapshot(h.usage.ProtocolUsage())
	}
	tx, err := h.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	scoped.read = tx
	today := utcDay(time.Now())
	days, err := scoped.dayTotals(ctx, owner, nil, seriesStart("daily", today), today)
	if err != nil {
		return nil, err
	}
	pending := map[string]trafficPair{}
	if err := scoped.ownerProtocolUsage(ctx, owner, pending); err != nil {
		return nil, err
	}
	total, err := protocolUsageSum(pending)
	if err != nil {
		return nil, err
	}
	if err := addPendingToToday(days, today, total); err != nil {
		return nil, err
	}
	return buildSeries("daily", today, days)
}
