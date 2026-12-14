package wgservice

import (
	"context"
	"strconv"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/l2tp"
)

var l2tpLoginSQL = `
SELECT u.username, a.user_resource_id::text, a.generation, a.credential_revision, a.password_id::text, a.password_version, a.key_id::text, a.password_nonce, a.password_ciphertext, a.issued_at
FROM l2tp_accounts a
JOIN user_accounts u ON u.resource_id = a.user_resource_id
WHERE a.node_id = $1 AND NOT u.deleted AND u.active AND u.policy->>'l2tp_enabled' = 'true' AND EXISTS (SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id AND l.is_main WHERE g.resource_id=u.resource_id AND g.desired)
ORDER BY a.user_resource_id
LIMIT ` + strconv.Itoa(command.MaxProtocolLogins+1)

func (s *Service) L2TPServiceLogins(ctx context.Context, nodeID string) (logins []l2tp.Login, ok bool, err error) {
	if err = ctx.Err(); err != nil {
		return nil, false, err
	}
	if s == nil || s.pool == nil || s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) || !command.ValidID(nodeID) {
		return nil, false, nil
	}
	rows, err := s.pool.Query(ctx, l2tpLoginSQL, nodeID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var loginName, resource, passwordID, accountKey string
		var generation, revision, version, issued int64
		var nonce, body []byte
		if err = rows.Scan(&loginName, &resource, &generation, &revision, &passwordID, &version, &accountKey, &nonce, &body, &issued); err != nil {
			clearL2TPLogins(logins)
			return nil, false, err
		}
		secret, openErr := s.openL2TPPassword(nodeID, resource, passwordID, accountKey, generation, revision, version, issued, nonce, body)
		clear(body)
		if openErr != nil || len(logins) == command.MaxProtocolLogins || !command.ValidLoginName(loginName) {
			clear(secret)
			clearL2TPLogins(logins)
			return nil, false, ErrStorage
		}
		logins = append(logins, l2tp.Login{Name: loginName, Password: secret})
	}
	if err = rows.Err(); err != nil {
		clearL2TPLogins(logins)
		return nil, false, err
	}
	return logins, true, nil
}

func ClearL2TPLogins(logins []l2tp.Login) { clearL2TPLogins(logins) }

func clearL2TPLogins(logins []l2tp.Login) {
	for i := range logins {
		clear(logins[i].Password)
	}
}
