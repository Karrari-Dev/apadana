package nodesvc

import (
	"context"
	"fmt"
	"net/netip"

	"apadana.local/apadana/internal/domain/vpnpool"
	"github.com/jackc/pgx/v5"
)

func NextNodePool(used []netip.Prefix) (netip.Prefix, error) {
	blocked := append(vpnpool.Reserved(), vpnpool.CommonLAN()...)
	blocked = append(blocked, used...)
	for _, second := range nodePoolOctets() {
		candidate := netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", second))
		if poolBlocked(candidate, blocked) {
			continue
		}
		return candidate, nil
	}
	return netip.Prefix{}, ErrConflict
}

func nodePoolOctets() []int {
	out := make([]int, 0, 256)
	for second := 80; second <= 255; second++ {
		out = append(out, second)
	}
	for second := 0; second <= 79; second++ {
		out = append(out, second)
	}
	return out
}

func poolBlocked(candidate netip.Prefix, blocked []netip.Prefix) bool {
	for _, item := range blocked {
		if item.IsValid() && candidate.Overlaps(item) {
			return true
		}
	}
	return false
}

func (s *Service) allocateWireGuardPool(ctx context.Context, tx pgx.Tx) (netip.Prefix, error) {
	if _, err := tx.Exec(ctx, `LOCK TABLE remote_nodes IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return netip.Prefix{}, err
	}
	used, err := prefixList(ctx, tx, `SELECT pool::text FROM wireguard_interfaces`)
	if err != nil {
		return netip.Prefix{}, err
	}
	remote, err := prefixList(ctx, tx, `SELECT wireguard_pool::text FROM remote_nodes WHERE wireguard_pool IS NOT NULL`)
	if err != nil {
		return netip.Prefix{}, err
	}
	return NextNodePool(append(used, remote...))
}

func prefixList(ctx context.Context, tx pgx.Tx, query string) ([]netip.Prefix, error) {
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netip.Prefix
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		pool, err := netip.ParsePrefix(raw)
		if err != nil || !pool.IsValid() {
			return nil, ErrStorage
		}
		out = append(out, pool)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
