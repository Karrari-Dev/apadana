package wgservice

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/clientprofile"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/ovpnservice"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/openvpn"
	"apadana.local/apadana/internal/protocols/sessionview"
	"github.com/jackc/pgx/v5"
)

type SubscriptionLink struct {
	Token   string
	Path    string
	OwnerID int64
}

func (SubscriptionLink) String() string   { return "wgservice.SubscriptionLink{[REDACTED]}" }
func (SubscriptionLink) GoString() string { return "wgservice.SubscriptionLink{[REDACTED]}" }
func (SubscriptionLink) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.SubscriptionLink{[REDACTED]}")
}

type SubscriptionPage struct {
	Username, Status, Reason, NodeName, Address string
	NodeID                                      int64
	OwnerID                                     int64
	Used, Rx, Tx                                int64
	Limit                                       *int64
	Expiry                                      *time.Time
	Days                                        *int
	Downloads, Online                           bool
	Sessions                                    int
	OnlineProtocols                             []string
	LastOnline                                  *time.Time
	Nodes                                       []SubscriptionNode
	Protocols                                   []SubscriptionProtocol
}

type SubscriptionNode struct {
	ID               int64
	Name, Address    string
	Node             string
	OpenVPNTransport string
}

type SubscriptionProtocol struct {
	Protocol, Label, Filename string
	Downloadable, Online      bool
	Sessions                  int
	Connected, Seen           *time.Time
}

func (SubscriptionPage) String() string   { return "wgservice.SubscriptionPage{[REDACTED]}" }
func (SubscriptionPage) GoString() string { return "wgservice.SubscriptionPage{[REDACTED]}" }
func (SubscriptionPage) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.SubscriptionPage{[REDACTED]}")
}

type OpenVPNSubscription struct {
	Username string
	NodeID   int64
	Filename string
	Content  string
	Password string
}

func (OpenVPNSubscription) String() string   { return "wgservice.OpenVPNSubscription{[REDACTED]}" }
func (OpenVPNSubscription) GoString() string { return "wgservice.OpenVPNSubscription{[REDACTED]}" }
func (OpenVPNSubscription) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.OpenVPNSubscription{[REDACTED]}")
}

func (s *Service) SubscriptionLink(ctx context.Context, hash [32]byte, userID int64, rotate bool) (SubscriptionLink, error) {
	if userID < 1 {
		return SubscriptionLink{}, ErrInvalid
	}
	var link SubscriptionLink
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		link, err = s.subscriptionLinkOnce(ctx, hash, userID, rotate)
		if !errors.Is(err, ErrConflict) {
			break
		}
	}
	return link, err
}

func (s *Service) subscriptionLinkOnce(ctx context.Context, hash [32]byte, userID int64, rotate bool) (SubscriptionLink, error) {
	if err := s.subscriptionConfigured(); err != nil {
		return SubscriptionLink{}, err
	}
	var link SubscriptionLink
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		var locked int
		err = tx.QueryRow(ctx, `SELECT 1 FROM user_accounts WHERE id=$1 FOR UPDATE`, userID).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		account, err := s.users.GetTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		if err = s.ownAccount(actor, account.OwnerID); err != nil {
			return err
		}
		if !subscriptionEligible(account) {
			return ErrNotFound
		}
		token, err := s.writeSubscriptionLink(ctx, tx, account, rotate)
		if err != nil {
			return err
		}
		defer clear(token[:])
		link = subscriptionLink(token)
		link.OwnerID = account.OwnerID
		return nil
	})
	return link, serviceError(ctx, err)
}

func (s *Service) SubscriptionPage(ctx context.Context, text string) (SubscriptionPage, error) {
	rows, fresh := sessionview.ReadLive(time.Now())
	if !fresh {
		rows = nil
	}
	var page SubscriptionPage
	err := s.withSubscription(ctx, text, func(tx pgx.Tx, account users.Account) error {
		built, err := s.assemblePortal(ctx, tx, account, rows, time.Now().UTC())
		if err != nil {
			return err
		}
		built.OwnerID = account.OwnerID
		page = built
		return nil
	})
	return page, err
}

func (s *Service) SubscriptionOpenVPN(ctx context.Context, text string, nodeID int64, nodeSet bool) (OpenVPNSubscription, error) {
	return s.SubscriptionOpenVPNTransport(ctx, text, nodeID, nodeSet, "")
}

func (s *Service) SubscriptionOpenVPNTransport(ctx context.Context, text string, nodeID int64, nodeSet bool, requestedTransport string) (OpenVPNSubscription, error) {
	var result OpenVPNSubscription
	err := s.withSubscription(ctx, text, func(tx pgx.Tx, account users.Account) error {
		if !account.Policy.OpenVPNEnabled {
			return ErrNotFound
		}
		closed, err := s.portalClosed(ctx, tx, account)
		if err != nil {
			return err
		}
		if closed {
			return ErrClosed
		}
		chosen, err := s.portalNode(ctx, tx, account, nodeID, nodeSet)
		if err != nil {
			return err
		}
		if chosen > 1 {
			return s.fillStoredOpenVPN(ctx, tx, account, chosen, requestedTransport, &result)
		}
		material, certificate, password, err := s.subscriptionMaterial(ctx, tx, account)
		if err != nil {
			return err
		}
		defer clear(certificate.Ciphertext)
		defer clear(password.Ciphertext)
		public, nodeName, host, err := s.openVPNLocation(ctx, tx, account, material.NodeID, chosen)
		if err != nil {
			return err
		}
		profile, err := openvpn.ClientFileNamed(s.openVPNKey, material, certificate, password, host, ovpnservice.Listen().Port, account.Username)
		if err != nil {
			return ErrStorage
		}
		config := profile.Config()
		secret := profile.Password()
		defer clear(config)
		defer clear(secret)
		parts := bytes.Split(secret, []byte{'\n'})
		if len(parts) != 3 || string(parts[0]) != account.Username || !credentialPassword(parts[1]) || len(parts[2]) != 0 {
			return ErrStorage
		}
		result = OpenVPNSubscription{Username: account.Username, NodeID: public, Filename: clientprofile.RenderOpenVPN(protocolsettings.ConfigName("openvpn"), account.Username, nodeName), Content: string(config), Password: string(parts[1])}
		return nil
	})
	if err != nil {
		return OpenVPNSubscription{}, err
	}
	if result.NodeID > 1 {
		return result, nil
	}
	content, filename, err := applyLocalOpenVPNTransport(result.Content, result.Filename, requestedTransport)
	if err != nil {
		return OpenVPNSubscription{}, err
	}
	result.Content = content
	result.Filename = filename
	return result, nil
}

type subscriptionOwnerKey struct{}

func WithSubscriptionOwner(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, subscriptionOwnerKey{}, id)
}

func SubscriptionOwner(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(subscriptionOwnerKey{}).(int64)
	return id, ok && id > 0
}

func (s *Service) withSubscription(ctx context.Context, text string, fn func(tx pgx.Tx, account users.Account) error) error {
	token, ok := parseSubscriptionToken(text)
	if !ok {
		return ErrNotFound
	}
	defer clear(token[:])
	if err := s.subscriptionConfigured(); err != nil {
		return err
	}
	sum := sha256.Sum256(token[:])
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var userID int64
		var keyID string
		var nonce, ciphertext []byte
		err := tx.QueryRow(ctx, `SELECT s.user_id, s.key_id::text, s.nonce, s.ciphertext
			FROM user_subscription_links s
			JOIN user_accounts u ON u.id = s.user_id
			WHERE s.token_hash=$1 AND NOT u.deleted`, sum[:]).Scan(&userID, &keyID, &nonce, &ciphertext)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		defer clear(ciphertext)
		account, err := s.users.GetTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !subscriptionEligible(account) {
			return ErrNotFound
		}
		if owner, ok := ctx.Value(subscriptionOwnerKey{}).(int64); ok && owner > 0 && account.OwnerID != owner {
			return ErrNotFound
		}
		if keyID != s.openVPNKeyID || len(nonce) != 12 || len(ciphertext) != 48 {
			return ErrStorage
		}
		var n [12]byte
		copy(n[:], nonce)
		opened, err := openSubscriptionToken(keyID, account.ResourceID, s.openVPNKey, n, ciphertext)
		if err != nil {
			return err
		}
		defer clear(opened[:])
		if subtle.ConstantTimeCompare(opened[:], token[:]) != 1 {
			return ErrStorage
		}
		return fn(tx, account)
	})
	return serviceError(ctx, err)
}

func (s *Service) subscriptionConfigured() error {
	if s == nil || s.pool == nil || s.users == nil || s.openVPNKey == ([32]byte{}) || !command.ValidID(s.openVPNKeyID) {
		return ErrStorage
	}
	return nil
}

func subscriptionEligible(account users.Account) bool {
	if account.Deleted || !command.ValidID(account.ResourceID) {
		return false
	}
	for _, id := range account.NodeIDs {
		if command.ValidID(id) {
			return true
		}
	}
	return false
}

func (s *Service) subscriptionMaterial(ctx context.Context, tx pgx.Tx, account users.Account) (openvpn.Material, openvpn.Sealed, openvpn.Sealed, error) {
	var material openvpn.Material
	var certNonce, certBody, passNonce, passBody []byte
	err := tx.QueryRow(ctx, `SELECT node_id::text,generation,credential_revision,certificate_id::text,certificate_version,password_id::text,password_version,key_id::text,certificate_nonce,certificate_ciphertext,password_nonce,password_ciphertext FROM openvpn_accounts WHERE user_resource_id=$1`, account.ResourceID).Scan(
		&material.NodeID, &material.Generation, &material.CredentialRevision, &material.CertificateID, &material.CertificateVersion, &material.PasswordID, &material.PasswordVersion, &material.KeyID, &certNonce, &certBody, &passNonce, &passBody)
	if errors.Is(err, pgx.ErrNoRows) {
		return openvpn.Material{}, openvpn.Sealed{}, openvpn.Sealed{}, ErrNotFound
	}
	if err != nil {
		return openvpn.Material{}, openvpn.Sealed{}, openvpn.Sealed{}, err
	}
	if material.KeyID != s.openVPNKeyID || len(certNonce) != 12 || len(passNonce) != 12 || len(certBody) == 0 || len(passBody) == 0 {
		clear(certBody)
		clear(passBody)
		return openvpn.Material{}, openvpn.Sealed{}, openvpn.Sealed{}, ErrStorage
	}
	material.ResourceID = account.ResourceID
	material.Now = time.Unix(1, 0).UTC()
	certificate := openvpn.Sealed{Version: 1, KeyID: material.KeyID, Ciphertext: certBody}
	password := openvpn.Sealed{Version: 1, KeyID: material.KeyID, Ciphertext: passBody}
	copy(certificate.Nonce[:], certNonce)
	copy(password.Nonce[:], passNonce)
	return material, certificate, password, nil
}

func (s *Service) writeSubscriptionLink(ctx context.Context, tx pgx.Tx, account users.Account, rotate bool) ([32]byte, error) {
	existing, found, err := s.readSubscriptionLink(ctx, tx, account)
	if err != nil {
		return [32]byte{}, err
	}
	if found && !rotate {
		return existing, nil
	}
	clear(existing[:])
	token, err := newSubscriptionToken()
	if err != nil {
		return [32]byte{}, err
	}
	nonce, ciphertext, err := sealSubscriptionToken(s.openVPNKeyID, account.ResourceID, s.openVPNKey, token)
	if err != nil {
		clear(token[:])
		clear(ciphertext)
		return [32]byte{}, err
	}
	defer clear(ciphertext)
	sum := sha256.Sum256(token[:])
	if found {
		tag, err := tx.Exec(ctx, `UPDATE user_subscription_links SET token_hash=$2, key_id=$3, nonce=$4, ciphertext=$5 WHERE user_id=$1`, account.ID, sum[:], s.openVPNKeyID, nonce[:], ciphertext)
		if err != nil || tag.RowsAffected() != 1 {
			clear(token[:])
			if err == nil {
				err = ErrStorage
			}
			return [32]byte{}, err
		}
		return token, nil
	}
	tag, err := tx.Exec(ctx, `INSERT INTO user_subscription_links(user_id, token_hash, key_id, nonce, ciphertext) VALUES($1,$2,$3,$4,$5) ON CONFLICT (user_id) DO NOTHING`, account.ID, sum[:], s.openVPNKeyID, nonce[:], ciphertext)
	if err != nil {
		clear(token[:])
		return [32]byte{}, err
	}
	if tag.RowsAffected() == 1 {
		return token, nil
	}
	clear(token[:])
	existing, found, err = s.readSubscriptionLink(ctx, tx, account)
	if err != nil || !found {
		if err == nil {
			err = ErrStorage
		}
		return [32]byte{}, err
	}
	return existing, nil
}

func (s *Service) readSubscriptionLink(ctx context.Context, tx pgx.Tx, account users.Account) ([32]byte, bool, error) {
	var keyID string
	var nonce, ciphertext []byte
	err := tx.QueryRow(ctx, `SELECT key_id::text, nonce, ciphertext FROM user_subscription_links WHERE user_id=$1 FOR UPDATE`, account.ID).Scan(&keyID, &nonce, &ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return [32]byte{}, false, nil
	}
	if err != nil {
		return [32]byte{}, false, err
	}
	defer clear(ciphertext)
	if keyID != s.openVPNKeyID || len(nonce) != 12 || len(ciphertext) != 48 {
		return [32]byte{}, false, ErrStorage
	}
	var n [12]byte
	copy(n[:], nonce)
	token, err := openSubscriptionToken(keyID, account.ResourceID, s.openVPNKey, n, ciphertext)
	if err != nil {
		return [32]byte{}, false, err
	}
	return token, true, nil
}

func subscriptionLink(token [32]byte) SubscriptionLink {
	text := hex.EncodeToString(token[:])
	return SubscriptionLink{Token: text, Path: "/sub/" + text}
}

func parseSubscriptionToken(text string) ([32]byte, bool) {
	var token [32]byte
	if len(text) != 64 {
		return token, false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return token, false
		}
	}
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != text {
		clear(raw)
		return token, false
	}
	copy(token[:], raw)
	clear(raw)
	if token == ([32]byte{}) {
		return token, false
	}
	return token, true
}

func newSubscriptionToken() ([32]byte, error) {
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil || token == ([32]byte{}) {
		return [32]byte{}, ErrStorage
	}
	return token, nil
}

func subscriptionAAD(keyID, resource string) []byte {
	return []byte("APADANA\x00subscription-link\x00v1\x00" + keyID + "\x00" + resource)
}

func sealSubscriptionToken(keyID, resource string, key, token [32]byte) ([12]byte, []byte, error) {
	defer clear(key[:])
	var nonce [12]byte
	if key == ([32]byte{}) || token == ([32]byte{}) || !command.ValidID(keyID) || !command.ValidID(resource) {
		return nonce, nil, ErrStorage
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nonce, nil, ErrStorage
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nonce, nil, ErrStorage
	}
	if _, err = rand.Read(nonce[:]); err != nil || nonce == ([12]byte{}) {
		return nonce, nil, ErrStorage
	}
	sealed := aead.Seal(nil, nonce[:], token[:], subscriptionAAD(keyID, resource))
	if len(sealed) != 48 {
		clear(sealed)
		return nonce, nil, ErrStorage
	}
	return nonce, sealed, nil
}

func openSubscriptionToken(keyID, resource string, key [32]byte, nonce [12]byte, ciphertext []byte) ([32]byte, error) {
	defer clear(key[:])
	var token [32]byte
	if key == ([32]byte{}) || !command.ValidID(keyID) || !command.ValidID(resource) || len(ciphertext) != 48 {
		return token, ErrStorage
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return token, ErrStorage
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return token, ErrStorage
	}
	plain, err := aead.Open(nil, nonce[:], ciphertext, subscriptionAAD(keyID, resource))
	if err != nil || len(plain) != len(token) {
		clear(plain)
		return token, ErrStorage
	}
	copy(token[:], plain)
	clear(plain)
	if token == ([32]byte{}) {
		return token, ErrStorage
	}
	return token, nil
}

func openVPNClientHost(endpoint string) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || port == "" || strings.ContainsAny(host, " \t\r\n#\"'\\/%:") {
		return "", ErrStorage
	}
	if ip := net.ParseIP(host); ip != nil && (ip.To4() == nil || ip.String() != host) {
		return "", ErrStorage
	}
	if ExportHost != nil {
		if custom := strings.TrimSpace(ExportHost()); custom != "" && !strings.ContainsAny(custom, " \t\r\n#\"'\\/%:") {
			host = custom
		}
	}
	return host, nil
}

var ExportHost func() string
