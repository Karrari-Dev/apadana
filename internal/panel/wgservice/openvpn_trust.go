package wgservice

import (
	"context"
	"errors"
	"strconv"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/openvpn"
	"github.com/jackc/pgx/v5"
)

var openVPNLoginSQL = `SELECT u.username,a.user_resource_id::text,a.generation,a.credential_revision,a.certificate_id::text,a.certificate_version,a.certificate_nonce,a.certificate_ciphertext,a.password_id::text,a.password_version,a.key_id::text,a.password_nonce,a.password_ciphertext FROM openvpn_accounts a JOIN user_accounts u ON u.resource_id=a.user_resource_id WHERE a.node_id=$1 AND NOT u.deleted AND u.active AND u.policy->>'openvpn_enabled' = 'true' AND EXISTS (SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id AND l.is_main WHERE g.resource_id=u.resource_id AND g.desired) ORDER BY a.user_resource_id LIMIT ` + strconv.Itoa(command.MaxProtocolLogins+1)

func (s *Service) OpenVPNServiceTrust(ctx context.Context, nodeID string) (leaf openvpn.Leaf, logins []openvpn.Login, ok bool, err error) {
	if err = ctx.Err(); err != nil {
		return openvpn.Leaf{}, nil, false, err
	}
	if s == nil || s.pool == nil || s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) || !command.ValidID(nodeID) {
		return openvpn.Leaf{}, nil, false, nil
	}
	var authorityID, serverID, serverKey string
	var generation, revision, version int64
	var nonce, body []byte
	err = s.pool.QueryRow(ctx, `SELECT authority_id::text,server_id::text,generation,revision,version,key_id::text,nonce,ciphertext FROM openvpn_servers WHERE node_id=$1`, nodeID).Scan(&authorityID, &serverID, &generation, &revision, &version, &serverKey, &nonce, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return openvpn.Leaf{}, nil, false, nil
	}
	if err != nil {
		return openvpn.Leaf{}, nil, false, err
	}
	defer clear(body)
	if serverKey != s.openVPNKeyID || len(nonce) != 12 || len(body) == 0 {
		return openvpn.Leaf{}, nil, false, ErrStorage
	}
	var nonceFixed [12]byte
	copy(nonceFixed[:], nonce)
	server := openvpn.ServerMaterial{
		KeyID: serverKey, NodeID: nodeID, AuthorityID: authorityID, ServerID: serverID,
		Generation: generation, Revision: revision, Version: version, Now: time.Unix(1_700_000_000, 0).UTC(),
	}
	leaf, err = openvpn.OpenServer(s.openVPNKey, server, openvpn.Sealed{Version: 1, KeyID: serverKey, Nonce: nonceFixed, Ciphertext: body})
	if err != nil {
		return openvpn.Leaf{}, nil, false, ErrStorage
	}
	rows, err := s.pool.Query(ctx, openVPNLoginSQL, nodeID)
	if err != nil {
		return openvpn.Leaf{}, nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var loginName, resource, certificateID, passwordID, accountKey string
		var accountGeneration, credentialRevision, certificateVersion, passwordVersion int64
		var certificateNonce, certificateBody, passwordNonce, passwordBody []byte
		if err = rows.Scan(&loginName, &resource, &accountGeneration, &credentialRevision, &certificateID, &certificateVersion, &certificateNonce, &certificateBody, &passwordID, &passwordVersion, &accountKey, &passwordNonce, &passwordBody); err != nil {
			clearLogins(logins)
			return openvpn.Leaf{}, nil, false, err
		}
		if len(logins) == command.MaxProtocolLogins || accountKey != s.openVPNKeyID || len(passwordNonce) != 12 || len(passwordBody) == 0 || len(certificateNonce) != 12 || len(certificateBody) == 0 || !command.ValidID(resource) || !command.ValidLoginName(loginName) {
			clear(passwordBody)
			clear(certificateBody)
			clearLogins(logins)
			return openvpn.Leaf{}, nil, false, ErrStorage
		}
		var passwordNonceFixed, certificateNonceFixed [12]byte
		copy(passwordNonceFixed[:], passwordNonce)
		copy(certificateNonceFixed[:], certificateNonce)
		material := openvpn.Material{
			KeyID: accountKey, NodeID: nodeID, ResourceID: resource,
			Generation: accountGeneration, CredentialRevision: credentialRevision,
			CertificateID: certificateID, PasswordID: passwordID,
			CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: server.Now,
		}
		secret, openErr := openvpn.OpenPassword(s.openVPNKey, material, openvpn.Sealed{Version: 1, KeyID: accountKey, Nonce: passwordNonceFixed, Ciphertext: passwordBody})
		clear(passwordBody)
		opened, certErr := openvpn.OpenCertificate(s.openVPNKey, material, openvpn.Sealed{Version: 1, KeyID: accountKey, Nonce: certificateNonceFixed, Ciphertext: certificateBody})
		clear(certificateBody)
		if openErr != nil || certErr != nil || opened.Client == nil || opened.Client.SerialNumber == nil {
			clear(secret)
			clearLogins(logins)
			return openvpn.Leaf{}, nil, false, ErrStorage
		}
		logins = append(logins, openvpn.Login{Name: resource, Username: loginName, Password: secret, Serial: opened.Client.SerialNumber.String()})
	}
	if err = rows.Err(); err != nil {
		clearLogins(logins)
		return openvpn.Leaf{}, nil, false, err
	}
	return leaf, logins, true, nil
}

func ClearOpenVPNLogins(logins []openvpn.Login) { clearLogins(logins) }

func clearLogins(logins []openvpn.Login) {
	for i := range logins {
		clear(logins[i].Password)
	}
}
