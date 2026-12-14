package wgservice

import (
	"context"

	"apadana.local/apadana/internal/domain/command"
)

type ProtocolStamps struct {
	OpenVPN, Ocserv, L2TP string
}

var protocolStampSQL = `WITH admit AS (
 SELECT u.resource_id, u.username, u.policy FROM user_accounts u
 WHERE NOT u.deleted AND u.active
 AND EXISTS (SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id AND l.is_main WHERE g.resource_id=u.resource_id AND g.desired))
SELECT
 md5(coalesce(string_agg(concat_ws('/',u.username,o.user_resource_id,o.generation,o.credential_revision,o.certificate_id,o.certificate_version,encode(o.certificate_nonce,'hex'),o.password_id,o.password_version,o.key_id,encode(o.password_nonce,'hex')), ',' ORDER BY o.user_resource_id) FILTER (WHERE o.user_resource_id IS NOT NULL AND u.policy->>'openvpn_enabled' = 'true'),''))
 || ':' || coalesce((SELECT md5(concat_ws('/',authority_id,server_id,generation,revision,version,key_id,encode(nonce,'hex'))) FROM openvpn_servers WHERE node_id=$1),''),
 md5(coalesce(string_agg(concat_ws('/',u.username,c.user_resource_id,c.generation,c.credential_revision,c.password_id,c.password_version,c.key_id,encode(c.password_nonce,'hex'),c.issued_at), ',' ORDER BY c.user_resource_id) FILTER (WHERE c.user_resource_id IS NOT NULL AND u.policy->>'anyconnect_enabled' = 'true'),''))
 || ':' || coalesce((SELECT md5(string_agg(concat_ws('/',id,endpoint), ',' ORDER BY id)) FROM wireguard_interfaces WHERE node_id=$1),''),
 md5(coalesce(string_agg(concat_ws('/',u.username,t.user_resource_id,t.generation,t.credential_revision,t.password_id,t.password_version,t.key_id,encode(t.password_nonce,'hex'),t.issued_at), ',' ORDER BY t.user_resource_id) FILTER (WHERE t.user_resource_id IS NOT NULL AND u.policy->>'l2tp_enabled' = 'true'),''))
FROM admit u
LEFT JOIN openvpn_accounts o ON o.user_resource_id=u.resource_id AND o.node_id=$1
LEFT JOIN ocserv_accounts c ON c.user_resource_id=u.resource_id AND c.node_id=$1
LEFT JOIN l2tp_accounts t ON t.user_resource_id=u.resource_id AND t.node_id=$1`

func (s *Service) ProtocolStamps(ctx context.Context, nodeID string) (ProtocolStamps, error) {
	var out ProtocolStamps
	if s == nil || s.pool == nil || !command.ValidID(nodeID) {
		return out, ErrInvalid
	}
	err := s.pool.QueryRow(ctx, protocolStampSQL, nodeID).Scan(&out.OpenVPN, &out.Ocserv, &out.L2TP)
	return out, err
}
