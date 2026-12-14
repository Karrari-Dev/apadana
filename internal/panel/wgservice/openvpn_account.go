package wgservice

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/openvpn"
	"github.com/jackc/pgx/v5"
)

func (s *Service) ensureOpenVPNAccount(ctx context.Context, tx pgx.Tx, user users.Account, plain []byte) error {
	if user.Deleted || !user.Policy.OpenVPNEnabled {
		return nil
	}
	if len(plain) > 0 && !credentialPassword(plain) {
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
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM openvpn_accounts WHERE user_resource_id=$1)`, user.ResourceID).Scan(&present); err != nil {
		return err
	}
	if present && len(plain) == 0 {
		return s.renewOpenVPNClientIfDue(ctx, tx, user.ResourceID, node)
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "openvpn-authority:"+node); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM openvpn_accounts WHERE user_resource_id=$1)`, user.ResourceID).Scan(&present); err != nil {
		return err
	}
	if present {
		if len(plain) == 0 {
			return nil
		}
		return s.replaceOpenVPNPassword(ctx, tx, user.ResourceID, node, plain)
	}
	authority, authorityMaterial, err := s.openVPNAuthority(ctx, tx, node)
	if err != nil {
		return err
	}
	defer clear(authority.Ciphertext)
	certificateID, err := randomUUID()
	if err != nil {
		return err
	}
	passwordID, err := randomUUID()
	if err != nil {
		return err
	}
	client := openvpn.Material{
		KeyID: s.openVPNKeyID, NodeID: node, ResourceID: user.ResourceID,
		Generation: 1, CredentialRevision: 1,
		CertificateID: certificateID, PasswordID: passwordID,
		CertificateVersion: 1, PasswordVersion: 1, Now: time.Now().UTC(),
	}
	var issued openvpn.Issued
	if len(plain) == 0 {
		issued, err = openvpn.IssueClient(s.openVPNKey, authority, authorityMaterial, client, rand.Reader)
	} else {
		issued, err = openvpn.IssueClientPassword(s.openVPNKey, authority, authorityMaterial, client, plain, rand.Reader)
	}
	if err != nil {
		return ErrStorage
	}
	defer clear(issued.Certificate.Ciphertext)
	defer clear(issued.Password.Ciphertext)
	_, err = tx.Exec(ctx, `INSERT INTO openvpn_accounts(user_resource_id,node_id,generation,credential_revision,certificate_id,certificate_version,password_id,password_version,key_id,certificate_nonce,certificate_ciphertext,password_nonce,password_ciphertext) VALUES($1,$2,1,1,$3,1,$4,1,$5,$6,$7,$8,$9)`,
		user.ResourceID, node, certificateID, passwordID, s.openVPNKeyID, issued.Certificate.Nonce[:], issued.Certificate.Ciphertext, issued.Password.Nonce[:], issued.Password.Ciphertext)
	return err
}

func (s *Service) replaceOpenVPNPassword(ctx context.Context, tx pgx.Tx, resource, node string, plain []byte) error {
	var generation, revision, certificateVersion, passwordVersion int64
	var certificateID, passwordID, keyID string
	err := tx.QueryRow(ctx, `SELECT generation, credential_revision, certificate_id::text, certificate_version, password_id::text, password_version, key_id::text FROM openvpn_accounts WHERE user_resource_id=$1 AND node_id=$2`, resource, node).Scan(&generation, &revision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &keyID)
	if err != nil || keyID != s.openVPNKeyID {
		return ErrStorage
	}
	material := openvpn.Material{
		KeyID: keyID, NodeID: node, ResourceID: resource,
		Generation: generation, CredentialRevision: revision,
		CertificateID: certificateID, PasswordID: passwordID,
		CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: time.Unix(1_700_000_000, 0).UTC(),
	}
	sealed, err := openvpn.SealClientPassword(s.openVPNKey, material, plain, rand.Reader)
	if err != nil || len(sealed.Ciphertext) == 0 {
		clear(sealed.Ciphertext)
		return ErrStorage
	}
	defer clear(sealed.Ciphertext)
	_, err = tx.Exec(ctx, `UPDATE openvpn_accounts SET password_nonce=$1, password_ciphertext=$2 WHERE user_resource_id=$3 AND node_id=$4`, sealed.Nonce[:], sealed.Ciphertext, resource, node)
	return err
}

func (s *Service) EnsureOpenVPNService(ctx context.Context, nodeID string) error {
	if s == nil || s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) || !command.ValidID(nodeID) {
		return nil
	}
	return s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		sealed, _, err := s.openVPNAuthority(ctx, tx, nodeID)
		clear(sealed.Ciphertext)
		return err
	})
}

func (s *Service) openVPNAuthority(ctx context.Context, tx pgx.Tx, node string) (openvpn.Sealed, openvpn.AuthorityMaterial, error) {
	var material openvpn.AuthorityMaterial
	var nonce, ciphertext []byte
	err := tx.QueryRow(ctx, `SELECT authority_id,generation,revision,version,key_id,nonce,ciphertext FROM openvpn_authorities WHERE node_id=$1 FOR UPDATE`, node).Scan(&material.AuthorityID, &material.Generation, &material.Revision, &material.Version, &material.KeyID, &nonce, &ciphertext)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, err
	}
	if err == nil {
		if material.KeyID != s.openVPNKeyID || len(nonce) != len(openvpn.Sealed{}.Nonce) || len(ciphertext) == 0 {
			return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, ErrStorage
		}
		material.NodeID = node
		material.Now = time.Now().UTC()
		sealed := openvpn.Sealed{Version: 1, KeyID: material.KeyID, Ciphertext: ciphertext}
		copy(sealed.Nonce[:], nonce)
		if err = s.ensureOpenVPNServer(ctx, tx, node, sealed, material); err != nil {
			clear(sealed.Ciphertext)
			return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, err
		}
		return sealed, material, nil
	}
	authorityID, err := randomUUID()
	if err != nil {
		return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, err
	}
	material = openvpn.AuthorityMaterial{KeyID: s.openVPNKeyID, NodeID: node, AuthorityID: authorityID, Generation: 1, Revision: 1, Version: 1, Now: time.Now().UTC()}
	sealed, err := openvpn.IssueAuthority(s.openVPNKey, material, rand.Reader)
	if err != nil {
		return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, ErrStorage
	}
	_, err = tx.Exec(ctx, `INSERT INTO openvpn_authorities(node_id,authority_id,generation,revision,version,key_id,nonce,ciphertext) VALUES($1,$2,1,1,1,$3,$4,$5)`, node, authorityID, s.openVPNKeyID, sealed.Nonce[:], sealed.Ciphertext)
	if err != nil {
		clear(sealed.Ciphertext)
		return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, err
	}
	if err = s.ensureOpenVPNServer(ctx, tx, node, sealed, material); err != nil {
		clear(sealed.Ciphertext)
		return openvpn.Sealed{}, openvpn.AuthorityMaterial{}, err
	}
	return sealed, material, nil
}

func (s *Service) ensureOpenVPNServer(ctx context.Context, tx pgx.Tx, node string, authority openvpn.Sealed, material openvpn.AuthorityMaterial) error {
	var keyID string
	var nonce, ciphertext []byte
	err := tx.QueryRow(ctx, `SELECT key_id::text,nonce,ciphertext FROM openvpn_servers WHERE node_id=$1 FOR UPDATE`, node).Scan(&keyID, &nonce, &ciphertext)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		defer clear(ciphertext)
		if keyID != s.openVPNKeyID || len(nonce) != len(openvpn.Sealed{}.Nonce) || len(ciphertext) == 0 {
			return ErrStorage
		}
		return nil
	}
	serverID, err := randomUUID()
	if err != nil {
		return err
	}
	server := openvpn.ServerMaterial{
		KeyID: s.openVPNKeyID, NodeID: node, AuthorityID: material.AuthorityID, ServerID: serverID,
		Generation: 1, Revision: 1, Version: 1, Now: material.Now,
	}
	sealed, err := openvpn.IssueServer(s.openVPNKey, authority, material, server, rand.Reader)
	if err != nil {
		return ErrStorage
	}
	defer clear(sealed.Ciphertext)
	_, err = tx.Exec(ctx, `INSERT INTO openvpn_servers(node_id,authority_id,server_id,generation,revision,version,key_id,nonce,ciphertext) VALUES($1,$2,$3,1,1,1,$4,$5,$6)`, node, material.AuthorityID, serverID, s.openVPNKeyID, sealed.Nonce[:], sealed.Ciphertext)
	return err
}

func (s *Service) renewOpenVPNClientIfDue(ctx context.Context, tx pgx.Tx, resource, node string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "openvpn-authority:"+node); err != nil {
		return err
	}
	var generation, revision, certificateVersion, passwordVersion int64
	var certificateID, passwordID, keyID string
	var certNonce, certBody, passNonce, passBody []byte
	err := tx.QueryRow(ctx, `SELECT generation, credential_revision, certificate_id::text, certificate_version, password_id::text, password_version, key_id::text, certificate_nonce, certificate_ciphertext, password_nonce, password_ciphertext FROM openvpn_accounts WHERE user_resource_id=$1 AND node_id=$2`, resource, node).Scan(&generation, &revision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &keyID, &certNonce, &certBody, &passNonce, &passBody)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil || keyID != s.openVPNKeyID || len(certNonce) != len(openvpn.Sealed{}.Nonce) || len(passNonce) != len(openvpn.Sealed{}.Nonce) {
		return ErrStorage
	}
	material := openvpn.Material{
		KeyID: keyID, NodeID: node, ResourceID: resource,
		Generation: generation, CredentialRevision: revision,
		CertificateID: certificateID, PasswordID: passwordID,
		CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: time.Now().UTC(),
	}
	certSealed := openvpn.Sealed{Version: 1, KeyID: keyID, Ciphertext: certBody}
	copy(certSealed.Nonce[:], certNonce)
	cert, err := openvpn.OpenCertificate(s.openVPNKey, material, certSealed)
	if err != nil {
		return nil
	}
	if !openvpn.ClientDue(cert.Client, time.Now().UTC()) {
		return nil
	}
	passSealed := openvpn.Sealed{Version: 1, KeyID: keyID, Ciphertext: passBody}
	copy(passSealed.Nonce[:], passNonce)
	password, err := openvpn.OpenPassword(s.openVPNKey, material, passSealed)
	if err != nil {
		return ErrStorage
	}
	defer clear(password)
	if _, err = tx.Exec(ctx, `DELETE FROM openvpn_accounts WHERE user_resource_id=$1 AND node_id=$2`, resource, node); err != nil {
		return err
	}
	authority, authorityMaterial, err := s.openVPNAuthority(ctx, tx, node)
	if err != nil {
		return err
	}
	defer clear(authority.Ciphertext)
	nextCertificate, err := randomUUID()
	if err != nil {
		return err
	}
	client := openvpn.Material{
		KeyID: s.openVPNKeyID, NodeID: node, ResourceID: resource,
		Generation: generation, CredentialRevision: revision + 1,
		CertificateID: nextCertificate, PasswordID: passwordID,
		CertificateVersion: 1, PasswordVersion: passwordVersion, Now: time.Now().UTC(),
	}
	issued, err := openvpn.IssueClientPassword(s.openVPNKey, authority, authorityMaterial, client, password, rand.Reader)
	if err != nil {
		return ErrStorage
	}
	defer clear(issued.Certificate.Ciphertext)
	defer clear(issued.Password.Ciphertext)
	_, err = tx.Exec(ctx, `INSERT INTO openvpn_accounts(user_resource_id,node_id,generation,credential_revision,certificate_id,certificate_version,password_id,password_version,key_id,certificate_nonce,certificate_ciphertext,password_nonce,password_ciphertext) VALUES($1,$2,$3,$4,$5,1,$6,$7,$8,$9,$10,$11,$12)`,
		resource, node, generation, revision+1, nextCertificate, passwordID, passwordVersion, s.openVPNKeyID, issued.Certificate.Nonce[:], issued.Certificate.Ciphertext, issued.Password.Nonce[:], issued.Password.Ciphertext)
	return err
}

type ExpiringCertificate struct {
	Username string
	Days     int
}

func (s *Service) ExpiringOpenVPN(ctx context.Context) ([]ExpiringCertificate, error) {
	if s == nil || s.pool == nil {
		return nil, ErrStorage
	}
	rows, err := s.pool.Query(ctx, `SELECT u.username, u.resource_id::text, a.node_id::text, a.generation, a.credential_revision, a.certificate_id::text, a.certificate_version, a.password_id::text, a.password_version, a.key_id::text, a.certificate_nonce, a.certificate_ciphertext FROM openvpn_accounts a JOIN user_accounts u ON u.resource_id=a.user_resource_id WHERE NOT u.deleted ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := []ExpiringCertificate{}
	for rows.Next() {
		var name, resource, node, certificateID, passwordID, keyID string
		var generation, revision, certificateVersion, passwordVersion int64
		var nonce, body []byte
		if err = rows.Scan(&name, &resource, &node, &generation, &revision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &keyID, &nonce, &body); err != nil {
			return nil, err
		}
		if keyID != s.openVPNKeyID || len(nonce) != len(openvpn.Sealed{}.Nonce) {
			continue
		}
		material := openvpn.Material{KeyID: keyID, NodeID: node, ResourceID: resource, Generation: generation, CredentialRevision: revision, CertificateID: certificateID, PasswordID: passwordID, CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: now}
		sealed := openvpn.Sealed{Version: 1, KeyID: keyID, Ciphertext: body}
		copy(sealed.Nonce[:], nonce)
		cert, err := openvpn.OpenCertificate(s.openVPNKey, material, sealed)
		if err != nil || cert.Client == nil || !openvpn.ClientDue(cert.Client, now) {
			continue
		}
		days := int(cert.Client.NotAfter.Sub(now).Hours() / 24)
		out = append(out, ExpiringCertificate{Username: name, Days: days})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return soonestCertificate(out), nil
}

func soonestCertificate(items []ExpiringCertificate) []ExpiringCertificate {
	if len(items) < 2 {
		return items
	}
	order := make([]ExpiringCertificate, 0, len(items))
	at := map[string]int{}
	for _, item := range items {
		pos, ok := at[item.Username]
		if !ok {
			at[item.Username] = len(order)
			order = append(order, item)
			continue
		}
		if item.Days < order[pos].Days {
			order[pos].Days = item.Days
		}
	}
	return order
}
