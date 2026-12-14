package wgservice

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/ovpnservice"
	"apadana.local/apadana/internal/protocols/openvpn"
	"github.com/jackc/pgx/v5"
)

func (s *Service) prepareOpenVPNDirectory(ctx context.Context, resourceID, dir string, settings openvpn.Settings) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !command.ValidID(resourceID) || !privateOpenVPNDirectory(abs) || !privateOpenVPNSettings(settings) {
		return ErrInvalid
	}
	if s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) {
		return ErrStorage
	}
	var node, certificateID, passwordID, accountKey, authorityID, serverID, serverKey string
	var generation, credentialRevision, certificateVersion, passwordVersion, serverGeneration, serverRevision, serverVersion int64
	var certificateNonce, certificateBody, passwordNonce, passwordBody, serverNonce, serverBody []byte
	err = s.pool.QueryRow(ctx, `SELECT a.node_id::text,a.generation,a.credential_revision,a.certificate_id::text,a.certificate_version,a.password_id::text,a.password_version,a.key_id::text,a.certificate_nonce,a.certificate_ciphertext,a.password_nonce,a.password_ciphertext,s.authority_id::text,s.server_id::text,s.generation,s.revision,s.version,s.key_id::text,s.nonce,s.ciphertext FROM openvpn_accounts a JOIN openvpn_servers s ON s.node_id=a.node_id WHERE a.user_resource_id=$1`, resourceID).Scan(
		&node, &generation, &credentialRevision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &accountKey, &certificateNonce, &certificateBody, &passwordNonce, &passwordBody, &authorityID, &serverID, &serverGeneration, &serverRevision, &serverVersion, &serverKey, &serverNonce, &serverBody)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStorage
		}
		return err
	}
	defer clear(certificateBody)
	defer clear(passwordBody)
	defer clear(serverBody)
	if accountKey != s.openVPNKeyID || serverKey != s.openVPNKeyID || len(certificateNonce) != 12 || len(passwordNonce) != 12 || len(serverNonce) != 12 {
		return ErrStorage
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	client := openvpn.Material{
		KeyID: accountKey, NodeID: node, ResourceID: resourceID,
		Generation: generation, CredentialRevision: credentialRevision,
		CertificateID: certificateID, PasswordID: passwordID,
		CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: now,
	}
	server := openvpn.ServerMaterial{
		KeyID: serverKey, NodeID: node, AuthorityID: authorityID, ServerID: serverID,
		Generation: serverGeneration, Revision: serverRevision, Version: serverVersion, Now: now,
	}
	var certificateNonceFixed, passwordNonceFixed, serverNonceFixed [12]byte
	copy(certificateNonceFixed[:], certificateNonce)
	copy(passwordNonceFixed[:], passwordNonce)
	copy(serverNonceFixed[:], serverNonce)
	leaf, err := openvpn.OpenServer(s.openVPNKey, server, openvpn.Sealed{Version: 1, KeyID: serverKey, Nonce: serverNonceFixed, Ciphertext: serverBody})
	if err != nil {
		return ErrStorage
	}
	opened, err := openvpn.OpenCertificate(s.openVPNKey, client, openvpn.Sealed{Version: 1, KeyID: accountKey, Nonce: certificateNonceFixed, Ciphertext: certificateBody})
	if err != nil {
		return ErrStorage
	}
	secret, err := openvpn.OpenPassword(s.openVPNKey, client, openvpn.Sealed{Version: 1, KeyID: accountKey, Nonce: passwordNonceFixed, Ciphertext: passwordBody})
	if err != nil {
		return ErrStorage
	}
	defer clear(secret)
	if opened.Client == nil || opened.Client.Subject.CommonName != resourceID || opened.Client.CheckSignatureFrom(leaf.CA) != nil {
		return ErrStorage
	}
	if err = openvpn.WriteService(abs, leaf, []openvpn.Login{{Name: resourceID, Password: secret}}, settings); err != nil {
		return ErrStorage
	}
	return nil
}

func privateOpenVPNDirectory(path string) bool {
	product := filepath.Clean(ovpnservice.Directory)
	clean := filepath.Clean(path)
	return clean != product && !strings.HasPrefix(clean, product+string(filepath.Separator))
}

func privateOpenVPNSettings(settings openvpn.Settings) bool {
	live := ovpnservice.Listen()
	return settings.Port != live.Port && settings.Device != live.Device && settings.Network != live.Network && settings.Address != "0.0.0.0" && settings.Network != "10.66.10.0"
}
