package wgservice

import (
	"context"
	"errors"
	"strconv"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/ocserv"
	"github.com/jackc/pgx/v5"
)

var ocservLoginSQL = `
SELECT u.username, a.user_resource_id::text, a.generation, a.credential_revision, a.password_id::text, a.password_version, a.key_id::text, a.password_nonce, a.password_ciphertext, a.issued_at
FROM ocserv_accounts a
JOIN user_accounts u ON u.resource_id = a.user_resource_id
WHERE a.node_id = $1 AND NOT u.deleted AND u.active AND u.policy->>'anyconnect_enabled' = 'true' AND EXISTS (SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id AND l.is_main WHERE g.resource_id=u.resource_id AND g.desired)
ORDER BY a.user_resource_id
LIMIT ` + strconv.Itoa(command.MaxProtocolLogins+1)

func (s *Service) OcservServiceLogins(ctx context.Context, nodeID string) (logins []ocserv.Login, ok bool, err error) {
	if err = ctx.Err(); err != nil {
		return nil, false, err
	}
	if s == nil || s.pool == nil || s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) || !command.ValidID(nodeID) {
		return nil, false, nil
	}
	rows, err := s.pool.Query(ctx, ocservLoginSQL, nodeID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var loginName, resource, passwordID, accountKey string
		var generation, revision, version, issued int64
		var nonce, body []byte
		if err = rows.Scan(&loginName, &resource, &generation, &revision, &passwordID, &version, &accountKey, &nonce, &body, &issued); err != nil {
			clearOcservLogins(logins)
			return nil, false, err
		}
		secret, openErr := s.openOcservPassword(nodeID, resource, passwordID, accountKey, generation, revision, version, issued, nonce, body)
		clear(body)
		if openErr != nil || len(logins) == command.MaxProtocolLogins || !command.ValidLoginName(loginName) {
			clear(secret)
			clearOcservLogins(logins)
			return nil, false, ErrStorage
		}
		logins = append(logins, ocserv.Login{Name: loginName, Password: secret})
	}
	if err = rows.Err(); err != nil {
		clearOcservLogins(logins)
		return nil, false, err
	}
	return logins, true, nil
}

func (s *Service) OcservClientHost(ctx context.Context, nodeID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.pool == nil || !command.ValidID(nodeID) {
		return "", ErrInvalid
	}
	iface, ok := s.interfaces[nodeID]
	if !ok || !command.ValidID(iface) {
		return "", nil
	}
	var endpoint string
	err := s.pool.QueryRow(ctx, `SELECT endpoint FROM wireguard_interfaces WHERE node_id=$1 AND id=$2`, nodeID, iface).Scan(&endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", ErrStorage
	}
	host, err := openVPNClientHost(endpoint)
	if err != nil || !ocserv.AcceptableCertificateHost(host) {
		return "", nil
	}
	return host, nil
}

func ClearOcservLogins(logins []ocserv.Login) { clearOcservLogins(logins) }

func clearOcservLogins(logins []ocserv.Login) {
	for i := range logins {
		clear(logins[i].Password)
	}
}

func (s *Service) openOcservPassword(node, resource, passwordID, keyID string, generation, revision, version, issued int64, nonce, body []byte) ([]byte, error) {
	if s == nil || keyID != s.openVPNKeyID || !command.ValidID(resource) || !command.ValidID(passwordID) || passwordID == resource || len(nonce) != 12 || !ocserv.PasswordCiphertextValid(len(body)) || issued < 1 {
		return nil, ErrStorage
	}
	var nonceFixed [12]byte
	copy(nonceFixed[:], nonce)
	return ocserv.OpenPassword(s.openVPNKey, ocserv.Material{
		KeyID: keyID, NodeID: node, ResourceID: resource, PasswordID: passwordID,
		Generation: generation, CredentialRevision: revision, PasswordVersion: version, Now: issued,
	}, ocserv.Sealed{Version: 1, KeyID: keyID, Nonce: nonceFixed, Ciphertext: append([]byte(nil), body...)})
}
