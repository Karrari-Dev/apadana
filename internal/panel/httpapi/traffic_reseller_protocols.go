package httpapi

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func (h *trafficHandler) resellerProtocols(ctx context.Context, owner int64) ([]trafficProtocol, error) {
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
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_admins WHERE id=$1 AND role='reseller' AND enabled)`, owner).Scan(&enabled); err != nil {
		return nil, err
	}
	if !enabled {
		return nil, errTrafficRange
	}
	pending := map[string]trafficPair{}
	if err := scoped.ownerProtocolUsage(ctx, owner, pending); err != nil {
		return nil, err
	}
	return scoped.protocolTotals(ctx, owner, nil, pending)
}
