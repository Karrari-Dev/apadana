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
	"apadana.local/apadana/internal/protocols/ocserv"
	"github.com/jackc/pgx/v5"
)

type AnyConnectExport struct {
	Username, Server, Password, Profile, Config, Filename string
	NodeID                                                int64
}

func (AnyConnectExport) String() string { return "wgservice.AnyConnectExport[redacted]" }
func (AnyConnectExport) GoString() string {
	return "wgservice.AnyConnectExport[redacted]"
}
func (AnyConnectExport) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.AnyConnectExport[redacted]")
}

type anyConnectSnapshot struct {
	resource, login, node, passwordID, keyID, host  string
	generation, credential, version, issued, public int64
	nonce                                           [12]byte
	ciphertext                                      []byte
}

func (s *Service) ExportAnyConnect(ctx context.Context, token [32]byte, userID, nodeID int64) (AnyConnectExport, error) {
	if err := s.ready(ctx, token); err != nil {
		return AnyConnectExport{}, err
	}
	if !publicID(userID) || !publicID(nodeID) {
		return AnyConnectExport{}, ErrInvalid
	}
	if nodeID > 1 {
		return s.exportStoredAnyConnect(ctx, token, userID, nodeID)
	}
	var snapshot anyConnectSnapshot
	var plain []byte
	defer func() {
		clear(plain)
		clear(snapshot.ciphertext)
	}()
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var e error
		snapshot, e = s.anyConnectSnapshotTx(ctx, tx, token, userID, nodeID)
		return e
	})
	if err != nil {
		return AnyConnectExport{}, serviceError(ctx, err)
	}
	plain, err = s.openOcservPassword(snapshot.node, snapshot.resource, snapshot.passwordID, snapshot.keyID, snapshot.generation, snapshot.credential, snapshot.version, snapshot.issued, snapshot.nonce[:], snapshot.ciphertext)
	if err != nil {
		return AnyConnectExport{}, err
	}
	file, server, err := anyConnectClient(snapshot.host, snapshot.login, plain)
	if err != nil {
		return AnyConnectExport{}, err
	}
	var result AnyConnectExport
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, e := s.anyConnectSnapshotTx(ctx, tx, token, userID, nodeID)
		if e != nil {
			return e
		}
		defer clear(current.ciphertext)
		if !sameAnyConnect(snapshot, current) {
			return ErrConflict
		}
		result = AnyConnectExport{
			Username: snapshot.login, NodeID: nodeID, Server: server, Password: string(plain),
			Profile: file, Config: file, Filename: "anyconnect.txt",
		}
		return ctx.Err()
	})
	if err != nil {
		return AnyConnectExport{}, serviceError(ctx, err)
	}
	file, server, err = applyLocalAnyConnect(result.Config, result.Server)
	if err != nil {
		return AnyConnectExport{}, err
	}
	result.Config = file
	result.Profile = file
	result.Server = server
	return result, nil
}

func (s *Service) anyConnectSnapshotTx(ctx context.Context, tx pgx.Tx, hash [32]byte, userID, nodeID int64) (snap anyConnectSnapshot, err error) {
	defer func() {
		if err != nil {
			clear(snap.ciphertext)
			snap = anyConnectSnapshot{}
		}
	}()
	actor, err := s.actorTx(ctx, tx, hash)
	if err != nil {
		return anyConnectSnapshot{}, err
	}
	account, err := s.users.GetTx(ctx, tx, userID)
	if err != nil {
		return anyConnectSnapshot{}, err
	}
	if err = s.ownAccount(actor, account.OwnerID); err != nil {
		return anyConnectSnapshot{}, err
	}
	return s.anyConnectAccountSnapshot(ctx, tx, account, nodeID)
}

func (s *Service) anyConnectAccountSnapshot(ctx context.Context, tx pgx.Tx, account users.Account, nodeID int64) (snap anyConnectSnapshot, err error) {
	defer func() {
		if err != nil {
			clear(snap.ciphertext)
			snap = anyConnectSnapshot{}
		}
	}()
	if account.Deleted || !account.Active || !account.Policy.AnyConnectEnabled || !command.ValidID(account.ResourceID) || !command.ValidLoginName(account.Username) {
		return anyConnectSnapshot{}, ErrNotReady
	}
	location, err := s.users.GetLocationTx(ctx, tx, nodeID)
	if err != nil {
		return anyConnectSnapshot{}, err
	}
	if !contains(account.NodeIDs, location.NodeID) {
		return anyConnectSnapshot{}, ErrNotFound
	}
	ifaceID, ok := s.interfaces[location.NodeID]
	if !ok || ifaceID == "" {
		return anyConnectSnapshot{}, ErrNotReady
	}
	iface, err := s.wg.GetInterfaceTx(ctx, tx, location.NodeID, ifaceID)
	if err != nil {
		return anyConnectSnapshot{}, err
	}
	host, err := openVPNClientHost(iface.Endpoint)
	if err != nil {
		return anyConnectSnapshot{}, ErrNotReady
	}
	var nonce []byte
	err = tx.QueryRow(ctx, `SELECT generation, credential_revision, password_id::text, password_version, key_id::text, password_nonce, password_ciphertext, issued_at FROM ocserv_accounts WHERE user_resource_id=$1 AND node_id=$2 FOR SHARE`, account.ResourceID, location.NodeID).Scan(
		&snap.generation, &snap.credential, &snap.passwordID, &snap.version, &snap.keyID, &nonce, &snap.ciphertext, &snap.issued)
	if errors.Is(err, pgx.ErrNoRows) {
		return anyConnectSnapshot{}, ErrNotReady
	}
	if err != nil {
		return anyConnectSnapshot{}, err
	}
	if len(nonce) != 12 || !ocserv.PasswordCiphertextValid(len(snap.ciphertext)) {
		return anyConnectSnapshot{}, ErrStorage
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

func sameAnyConnect(a, b anyConnectSnapshot) bool {
	return a.resource == b.resource && a.login == b.login && a.node == b.node && a.passwordID == b.passwordID && a.keyID == b.keyID && a.host == b.host && a.generation == b.generation && a.credential == b.credential && a.version == b.version && a.issued == b.issued && a.public == b.public && a.nonce == b.nonce && bytes.Equal(a.ciphertext, b.ciphertext)
}

func anyConnectServer(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, " \t\r\n#\"'\\/%:") || ocserv.ProductSettings().Port != 41143 {
		return "", ErrInvalid
	}
	return host + ":41143", nil
}

func anyConnectClient(host, login string, plain []byte) (string, string, error) {
	if !command.ValidLoginName(login) || !ocserv.PasswordAccepted(plain) {
		return "", "", ErrInvalid
	}
	server, err := anyConnectServer(host)
	if err != nil {
		return "", "", err
	}
	file := fmt.Sprintf("host %s\nport 41143\nusername %s\npassword-file auth.txt\n", host, login)
	if passwordIsAField(file, login, plain) || !strings.Contains(file, "password-file auth.txt\n") || !strings.HasSuffix(server, ":41143") {
		return "", "", ErrInvalid
	}
	return file, server, nil
}
