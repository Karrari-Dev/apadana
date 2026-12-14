package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	WireGuardHistoryKeep  = 24 * time.Hour
	wireGuardHistoryBatch = 500
	wireGuardHistoryLimit = 20
)

func CompactWireGuardHistory(ctx context.Context, pool *pgxpool.Pool, keep time.Duration) (int64, error) {
	if pool == nil || ctx == nil || keep < 0 {
		return 0, ErrInvalid
	}
	var total int64
	for range wireGuardHistoryLimit {
		var removed int64
		if err := pool.QueryRow(ctx, `SELECT compact_wireguard_history(make_interval(secs => $1), $2)`, keep.Seconds(), wireGuardHistoryBatch).Scan(&removed); err != nil {
			return total, err
		}
		total += removed
		if removed < wireGuardHistoryBatch {
			break
		}
	}
	return total, nil
}
