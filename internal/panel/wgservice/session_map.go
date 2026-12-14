package wgservice

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"github.com/jackc/pgx/v5/pgxpool"
)

func PublishSessionMap(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || pool == nil {
		return nil
	}
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	peers, err := sessionPeers(short, pool)
	if err != nil {
		return err
	}
	elsewhere, err := sessionElsewhere(short, pool)
	if err != nil {
		return err
	}
	return sessioncount.WriteSessionFiles(sessioncount.SessionDir, peers, elsewhere)
}

func sessionPeers(ctx context.Context, pool *pgxpool.Pool) ([]sessioncount.Peer, error) {
	rows, err := pool.Query(ctx, `SELECT encode(p.public_key, 'base64'), u.username, host(p.address_ipv4), COALESCE(u.policy->>'max_connections', '')
FROM user_wireguard_bindings b
JOIN wireguard_placements p ON p.node_id = b.node_id AND p.resource_id = b.peer_resource_id
JOIN user_accounts u ON u.resource_id = b.user_resource_id
JOIN user_locations l ON l.node_id = b.node_id
WHERE b.is_current AND l.is_main AND p.state IN ('pending', 'active')
  AND NOT u.deleted AND u.active
  AND COALESCE(u.policy->>'wireguard_enabled', 'false') = 'true'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sessioncount.Peer
	for rows.Next() {
		var key, user, address, capText string
		if err = rows.Scan(&key, &user, &address, &capText); err != nil {
			return nil, err
		}
		addr, addrErr := netip.ParseAddr(address)
		if addrErr != nil || !addr.Is4() || !command.ValidLoginName(user) {
			continue
		}
		cap := 0
		if n, convErr := strconv.Atoi(strings.TrimSpace(capText)); convErr == nil && n >= 1 {
			cap = n
		}
		out = append(out, sessioncount.Peer{Key: strings.TrimSpace(key), User: user, Address: addr.String(), Cap: cap})
	}
	return out, rows.Err()
}

func sessionElsewhere(ctx context.Context, pool *pgxpool.Pool) (map[string]int, error) {
	rows, err := pool.Query(ctx, `SELECT username, COALESCE(SUM(sessions), 0) FROM remote_sessions GROUP BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var name string
		var total int
		if err = rows.Scan(&name, &total); err != nil {
			return nil, err
		}
		if command.ValidLoginName(name) && total > 0 {
			out[name] = total
		}
	}
	return out, rows.Err()
}
