package wgservice

import (
	"context"
	"time"

	"apadana.local/apadana/internal/protocols/sessionview"
)

func (s *Service) RecordLocalPresence(ctx context.Context, rows []sessionview.Row, observed time.Time) error {
	var protocols, subjects []string
	var starts []int64
	for _, row := range rows {
		switch row.Protocol {
		case "openvpn", "wireguard", "anyconnect", "l2tp_ipsec":
		default:
			continue
		}
		if row.Connected <= 0 || row.Connected > observed.Unix() {
			continue
		}
		protocols = append(protocols, row.Protocol)
		subjects = append(subjects, row.Subject)
		starts = append(starts, row.Connected)
	}
	if len(protocols) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO subscription_presence(resource_id,node_id,protocol,seen_at)
 SELECT DISTINCT u.resource_id,1,x.p,$4::timestamptz
 FROM unnest($1::text[],$2::text[],$3::bigint[]) AS x(p,s,c)
 JOIN user_accounts u ON NOT u.deleted AND u.active
  AND ((x.p='openvpn' AND u.resource_id::text=x.s) OR u.username=x.s)
  AND date_trunc('second',u.created_at) <= to_timestamp(x.c)
 JOIN user_assignments g ON g.resource_id=u.resource_id AND g.desired
 JOIN user_locations l ON l.node_id=g.node_id AND l.is_main
 WHERE u.policy->>(CASE x.p WHEN 'l2tp_ipsec' THEN 'l2tp' ELSE x.p END || '_enabled')='true'
 ON CONFLICT(resource_id,node_id,protocol) DO UPDATE SET seen_at=EXCLUDED.seen_at
 WHERE subscription_presence.seen_at < EXCLUDED.seen_at - interval '10 seconds'`, protocols, subjects, starts, observed)
	return err
}
