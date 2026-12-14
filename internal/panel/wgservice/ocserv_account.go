package wgservice

import (
	"context"
	"crypto/rand"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/ocserv"
	"github.com/jackc/pgx/v5"
)

func (s *Service) ensureOcservAccount(ctx context.Context, tx pgx.Tx, user users.Account, plain []byte) error {
	if user.Deleted || !user.Policy.AnyConnectEnabled {
		return nil
	}
	if len(plain) > 0 && !ocserv.PasswordAccepted(plain) {
		return ErrInvalid
	}
	node, err := credentialNode(ctx, tx, user.NodeIDs)
	if err != nil || node == "" {
		if err != nil {
			return err
		}
		return nil
	}
	if s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) {
		return ErrStorage
	}
	var present bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ocserv_accounts WHERE user_resource_id=$1)`, user.ResourceID).Scan(&present); err != nil {
		return err
	}
	if present && len(plain) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "ocserv-account:"+user.ResourceID); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ocserv_accounts WHERE user_resource_id=$1)`, user.ResourceID).Scan(&present); err != nil {
		return err
	}
	if present {
		if len(plain) == 0 {
			return nil
		}
		return s.replaceOcservPassword(ctx, tx, user.ResourceID, node, plain)
	}
	passwordID, err := randomUUID()
	if err != nil {
		return err
	}
	material := ocserv.Material{
		KeyID: s.openVPNKeyID, NodeID: node, ResourceID: user.ResourceID, PasswordID: passwordID,
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: time.Now().UTC().Unix(),
	}
	var sealed ocserv.Sealed
	if len(plain) == 0 {
		sealed, err = ocserv.Issue(s.openVPNKey, material, rand.Reader)
	} else {
		sealed, err = ocserv.SealPassword(s.openVPNKey, material, plain, rand.Reader)
	}
	if err != nil {
		return ErrStorage
	}
	defer clear(sealed.Ciphertext)
	if !ocserv.PasswordCiphertextValid(len(sealed.Ciphertext)) {
		return ErrStorage
	}
	_, err = tx.Exec(ctx, `INSERT INTO ocserv_accounts(user_resource_id,node_id,generation,credential_revision,password_id,password_version,key_id,password_nonce,password_ciphertext,issued_at) VALUES($1,$2,1,1,$3,1,$4,$5,$6,$7)`,
		user.ResourceID, node, passwordID, s.openVPNKeyID, sealed.Nonce[:], sealed.Ciphertext, material.Now)
	return err
}

func (s *Service) replaceOcservPassword(ctx context.Context, tx pgx.Tx, resource, node string, plain []byte) error {
	var generation, revision, version, issued int64
	var passwordID, keyID string
	err := tx.QueryRow(ctx, `SELECT generation, credential_revision, password_id::text, password_version, key_id::text, issued_at FROM ocserv_accounts WHERE user_resource_id=$1 AND node_id=$2`, resource, node).Scan(&generation, &revision, &passwordID, &version, &keyID, &issued)
	if err != nil || keyID != s.openVPNKeyID {
		return ErrStorage
	}
	material := ocserv.Material{
		KeyID: keyID, NodeID: node, ResourceID: resource, PasswordID: passwordID,
		Generation: generation, CredentialRevision: revision, PasswordVersion: version, Now: issued,
	}
	sealed, err := ocserv.SealPassword(s.openVPNKey, material, plain, rand.Reader)
	if err != nil || !ocserv.PasswordCiphertextValid(len(sealed.Ciphertext)) {
		clear(sealed.Ciphertext)
		return ErrStorage
	}
	defer clear(sealed.Ciphertext)
	_, err = tx.Exec(ctx, `UPDATE ocserv_accounts SET password_nonce=$1, password_ciphertext=$2 WHERE user_resource_id=$3 AND node_id=$4`, sealed.Nonce[:], sealed.Ciphertext, resource, node)
	return err
}
