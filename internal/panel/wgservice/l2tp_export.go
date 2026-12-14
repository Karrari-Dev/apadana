package wgservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/l2tp"
	"github.com/jackc/pgx/v5"
)

type L2TPExport struct {
	Username, Server, Password, IpsecPSK, Config, Filename string
	NodeID                                                 int64
}

func (L2TPExport) String() string { return "wgservice.L2TPExport[redacted]" }
func (L2TPExport) GoString() string {
	return "wgservice.L2TPExport[redacted]"
}
func (L2TPExport) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.L2TPExport[redacted]")
}

type l2tpSnapshot struct {
	resource, login, node, passwordID, keyID, host  string
	generation, credential, version, issued, public int64
	nonce                                           [12]byte
	ciphertext                                      []byte
}

func (s *Service) ExportL2TP(ctx context.Context, token [32]byte, userID, nodeID int64) (L2TPExport, error) {
	if err := s.ready(ctx, token); err != nil {
		return L2TPExport{}, err
	}
	if !publicID(userID) || !publicID(nodeID) {
		return L2TPExport{}, ErrInvalid
	}
	if nodeID > 1 {
		return s.exportStoredL2TP(ctx, token, userID, nodeID)
	}
	var snapshot l2tpSnapshot
	var plain []byte
	defer func() {
		clear(plain)
		clear(snapshot.ciphertext)
	}()
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var e error
		snapshot, e = s.l2tpSnapshotTx(ctx, tx, token, userID, nodeID)
		return e
	})
	if err != nil {
		return L2TPExport{}, serviceError(ctx, err)
	}
	plain, err = s.openL2TPPassword(snapshot.node, snapshot.resource, snapshot.passwordID, snapshot.keyID, snapshot.generation, snapshot.credential, snapshot.version, snapshot.issued, snapshot.nonce[:], snapshot.ciphertext)
	if err != nil {
		return L2TPExport{}, err
	}
	file, server, psk, err := l2tpClient(snapshot.host, snapshot.login, plain)
	if err != nil {
		return L2TPExport{}, err
	}
	var result L2TPExport
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, e := s.l2tpSnapshotTx(ctx, tx, token, userID, nodeID)
		if e != nil {
			return e
		}
		defer clear(current.ciphertext)
		if !sameL2TP(snapshot, current) {
			return ErrConflict
		}
		result = L2TPExport{
			Username: snapshot.login, NodeID: nodeID, Server: server, Password: string(plain),
			IpsecPSK: psk, Config: file, Filename: "l2tp.txt",
		}
		return ctx.Err()
	})
	if err != nil {
		return L2TPExport{}, serviceError(ctx, err)
	}
	host, hostErr := l2tp.HostPSK(l2tp.ProductDirectory)
	if hostErr != nil || !l2tp.HostPSKAccepted(host) {
		clear(host)
		return L2TPExport{}, ErrNotReady
	}
	result.IpsecPSK = string(host)
	clear(host)
	file, server, err = applyLocalL2TP(result.Config, result.Server)
	if err != nil {
		return L2TPExport{}, err
	}
	result.Config = file
	result.Server = server
	return result, nil
}

func (s *Service) l2tpSnapshotTx(ctx context.Context, tx pgx.Tx, hash [32]byte, userID, nodeID int64) (snap l2tpSnapshot, err error) {
	defer func() {
		if err != nil {
			clear(snap.ciphertext)
			snap = l2tpSnapshot{}
		}
	}()
	actor, err := s.actorTx(ctx, tx, hash)
	if err != nil {
		return l2tpSnapshot{}, err
	}
	account, err := s.users.GetTx(ctx, tx, userID)
	if err != nil {
		return l2tpSnapshot{}, err
	}
	if err = s.ownAccount(actor, account.OwnerID); err != nil {
		return l2tpSnapshot{}, err
	}
	return s.l2tpAccountSnapshot(ctx, tx, account, nodeID)
}

func (s *Service) l2tpAccountSnapshot(ctx context.Context, tx pgx.Tx, account users.Account, nodeID int64) (snap l2tpSnapshot, err error) {
	defer func() {
		if err != nil {
			clear(snap.ciphertext)
			snap = l2tpSnapshot{}
		}
	}()
	if account.Deleted || !account.Active || !account.Policy.L2TPEnabled || !command.ValidID(account.ResourceID) || !command.ValidLoginName(account.Username) {
		return l2tpSnapshot{}, ErrNotReady
	}
	location, err := s.users.GetLocationTx(ctx, tx, nodeID)
	if err != nil {
		return l2tpSnapshot{}, err
	}
	if !contains(account.NodeIDs, location.NodeID) {
		return l2tpSnapshot{}, ErrNotFound
	}
	ifaceID, ok := s.interfaces[location.NodeID]
	if !ok || ifaceID == "" {
		return l2tpSnapshot{}, ErrNotReady
	}
	iface, err := s.wg.GetInterfaceTx(ctx, tx, location.NodeID, ifaceID)
	if err != nil {
		return l2tpSnapshot{}, err
	}
	host, err := openVPNClientHost(iface.Endpoint)
	if err != nil {
		return l2tpSnapshot{}, ErrNotReady
	}
	var nonce []byte
	err = tx.QueryRow(ctx, `SELECT generation, credential_revision, password_id::text, password_version, key_id::text, password_nonce, password_ciphertext, issued_at FROM l2tp_accounts WHERE user_resource_id=$1 AND node_id=$2 FOR SHARE`, account.ResourceID, location.NodeID).Scan(
		&snap.generation, &snap.credential, &snap.passwordID, &snap.version, &snap.keyID, &nonce, &snap.ciphertext, &snap.issued)
	if errors.Is(err, pgx.ErrNoRows) {
		return l2tpSnapshot{}, ErrNotReady
	}
	if err != nil {
		return l2tpSnapshot{}, err
	}
	if len(nonce) != 12 || !l2tp.PasswordCiphertextValid(len(snap.ciphertext)) {
		return l2tpSnapshot{}, ErrStorage
	}
	copy(snap.nonce[:], nonce)
	clear(nonce)
	body := append([]byte(nil), snap.ciphertext...)
	clear(snap.ciphertext)
	snap.ciphertext = body
	snap.resource = account.ResourceID
	snap.login = account.Username
	snap.node = location.NodeID
	snap.host = host
	snap.public = nodeID
	return snap, nil
}

func (s *Service) openL2TPPassword(node, resource, passwordID, keyID string, generation, revision, version, issued int64, nonce, body []byte) ([]byte, error) {
	if s == nil || keyID != s.openVPNKeyID || !command.ValidID(resource) || !command.ValidID(passwordID) || passwordID == resource || len(nonce) != 12 || !l2tp.PasswordCiphertextValid(len(body)) || issued < 1 {
		return nil, ErrStorage
	}
	var nonceFixed [12]byte
	copy(nonceFixed[:], nonce)
	return l2tp.OpenPassword(s.openVPNKey, l2tp.Material{
		KeyID: keyID, NodeID: node, ResourceID: resource, PasswordID: passwordID,
		Generation: generation, CredentialRevision: revision, PasswordVersion: version, Now: issued,
	}, l2tp.Sealed{Version: 1, KeyID: keyID, Nonce: nonceFixed, Ciphertext: append([]byte(nil), body...)})
}

func sameL2TP(a, b l2tpSnapshot) bool {
	return a.resource == b.resource && a.login == b.login && a.node == b.node && a.passwordID == b.passwordID && a.keyID == b.keyID && a.host == b.host && a.generation == b.generation && a.credential == b.credential && a.version == b.version && a.issued == b.issued && a.public == b.public && a.nonce == b.nonce && bytes.Equal(a.ciphertext, b.ciphertext)
}

func l2tpServer(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, " \t\r\n#\"'\\/%:") {
		return "", ErrInvalid
	}
	return host, nil
}

func l2tpClient(host, login string, plain []byte) (string, string, string, error) {
	if !command.ValidLoginName(login) || !l2tp.PasswordAccepted(plain) {
		return "", "", "", ErrInvalid
	}
	server, err := l2tpServer(host)
	if err != nil {
		return "", "", "", err
	}
	file := fmt.Sprintf("server %s\nusername %s\n", host, login)
	if passwordIsAField(file, login, plain) || strings.Contains(file, "\nport ") || strings.Contains(server, ":") {
		return "", "", "", ErrInvalid
	}
	return file, server, "", nil
}

func passwordIsAField(file, login string, plain []byte) bool {
	secret := string(plain)
	if secret == "" {
		return false
	}
	label := map[string]bool{"server": true, "username": true, "host": true, "port": true, "password-file": true, "auth.txt": true, login: true}
	for _, line := range strings.Split(file, "\n") {
		if strings.HasPrefix(line, "username ") {
			continue
		}
		for _, field := range strings.Fields(line) {
			if field == secret && !label[field] {
				return true
			}
		}
	}
	return false
}
