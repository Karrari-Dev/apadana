package wgservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/openvpn"
	"apadana.local/apadana/internal/protocols/sessioncount"
	"github.com/jackc/pgx/v5"
)

func (s *Service) NodeDesired(ctx context.Context, nodeID int64) ([]nodesvc.DesiredAccount, error) {
	if nodeID < 2 {
		return nil, ErrInvalid
	}
	var out []nodesvc.DesiredAccount
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var protocols []string
		var nodeUUID string
		if err := tx.QueryRow(ctx, `SELECT l.node_id::text, n.protocols FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE n.id=$1`, nodeID).Scan(&nodeUUID, &protocols); err != nil {
			return fmt.Errorf("protocols: %w", err)
		}
		installed := map[string]bool{}
		for _, protocol := range protocols {
			installed[protocol] = true
		}
		rows, err := tx.Query(ctx, `SELECT u.username, u.resource_id::text, u.active, u.policy FROM remote_assignments a JOIN user_accounts u ON u.id=a.user_id WHERE a.node_id=$1 AND NOT u.deleted ORDER BY u.username`, nodeID)
		if err != nil {
			return fmt.Errorf("assigned: %w", err)
		}
		type assignedUser struct {
			name, resource string
			active         bool
			raw            []byte
		}
		pending := []assignedUser{}
		for rows.Next() {
			var item assignedUser
			if err = rows.Scan(&item.name, &item.resource, &item.active, &item.raw); err != nil {
				rows.Close()
				return fmt.Errorf("assigned: %w", err)
			}
			item.raw = append([]byte(nil), item.raw...)
			pending = append(pending, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return fmt.Errorf("assigned: %w", err)
		}
		for _, item := range pending {
			var policy users.Policy
			if err = json.Unmarshal(item.raw, &policy); err != nil {
				return fmt.Errorf("policy: %w", ErrStorage)
			}
			if !command.ValidLoginName(item.name) || !command.ValidID(item.resource) {
				continue
			}
			account, err := s.desiredAccount(ctx, tx, nodeID, nodeUUID, item.name, item.resource, item.active, policy, installed, true)
			if err != nil {
				return err
			}
			out = append(out, account)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []nodesvc.DesiredAccount{}
	}
	return out, nil
}

func desiredRebase(applied, desired int64) (int64, bool) {
	if applied <= desired || applied == math.MaxInt64 {
		return desired, false
	}
	return applied + 1, true
}

const (
	desiredPageLimit = 500
	desiredPageBytes = 200_000
)

func (s *Service) NodeDesiredPage(ctx context.Context, nodeID, applied, cursor, cursorRevision int64) (nodesvc.DesiredPage, error) {
	if nodeID < 2 || applied < 0 || cursor < 0 || cursorRevision < 0 {
		return nodesvc.DesiredPage{}, ErrInvalid
	}
	var page nodesvc.DesiredPage
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var desired int64
		var nodeUUID string
		var protocols []string
		if err := tx.QueryRow(ctx, `SELECT n.desired_revision, l.node_id::text, n.protocols FROM remote_nodes n JOIN user_locations l ON l.id=n.id WHERE n.id=$1`, nodeID).Scan(&desired, &nodeUUID, &protocols); err != nil {
			return fmt.Errorf("protocols: %w", err)
		}
		if target, ok := desiredRebase(applied, desired); ok {
			if err := tx.QueryRow(ctx, `UPDATE remote_nodes SET desired_revision=$2, updated_at=clock_timestamp() WHERE id=$1 RETURNING desired_revision`, nodeID, target).Scan(&desired); err != nil {
				return fmt.Errorf("rebase: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE remote_assignments SET revision=$2 WHERE node_id=$1`, nodeID, desired); err != nil {
				return fmt.Errorf("rebase: %w", err)
			}
		}
		if cursorRevision != desired {
			cursor = 0
		}
		page.Revision = desired
		if applied == desired {
			page.Unchanged = true
			return nil
		}
		installed := map[string]bool{}
		for _, protocol := range protocols {
			installed[protocol] = true
		}
		rows, err := tx.Query(ctx, `SELECT u.id, u.username, u.resource_id::text, u.active, u.policy, a.revision
FROM remote_assignments a JOIN user_accounts u ON u.id=a.user_id
WHERE a.node_id=$1 AND NOT u.deleted AND u.id>$2
ORDER BY u.id LIMIT $3`, nodeID, cursor, desiredPageLimit)
		if err != nil {
			return fmt.Errorf("assigned: %w", err)
		}
		type assignedUser struct {
			id             int64
			name, resource string
			active         bool
			raw            []byte
			revision       int64
		}
		pending := []assignedUser{}
		for rows.Next() {
			var item assignedUser
			if err = rows.Scan(&item.id, &item.name, &item.resource, &item.active, &item.raw, &item.revision); err != nil {
				rows.Close()
				return fmt.Errorf("assigned: %w", err)
			}
			item.raw = append([]byte(nil), item.raw...)
			pending = append(pending, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return fmt.Errorf("assigned: %w", err)
		}
		used := 2
		stopped := false
		for _, item := range pending {
			var account nodesvc.DesiredAccount
			if item.revision <= applied {
				account = nodesvc.DesiredAccount{Username: item.name, Unchanged: true}
			} else {
				if !command.ValidLoginName(item.name) || !command.ValidID(item.resource) {
					page.Cursor = item.id
					continue
				}
				var policy users.Policy
				if err = json.Unmarshal(item.raw, &policy); err != nil {
					return fmt.Errorf("policy: %w", ErrStorage)
				}
				account, err = s.desiredAccount(ctx, tx, nodeID, nodeUUID, item.name, item.resource, item.active, policy, installed, true)
				if err != nil {
					return err
				}
			}
			raw, err := json.Marshal(account)
			if err != nil {
				return ErrStorage
			}
			next := used + len(raw) + 1
			if len(page.Accounts) > 0 && next > desiredPageBytes {
				stopped = true
				break
			}
			page.Accounts = append(page.Accounts, account)
			page.Cursor = item.id
			used = next
		}
		page.Complete = !stopped && len(pending) < desiredPageLimit
		if page.Accounts == nil {
			page.Accounts = []nodesvc.DesiredAccount{}
		}
		return nil
	})
	if err != nil {
		return nodesvc.DesiredPage{}, err
	}
	return page, nil
}

func (s *Service) desiredAccount(ctx context.Context, tx pgx.Tx, nodeID int64, nodeUUID, name, resource string, active bool, policy users.Policy, installed map[string]bool, secrets bool) (nodesvc.DesiredAccount, error) {
	var panel string
	if secrets {
		if err := tx.QueryRow(ctx, `SELECT node_id::text FROM user_locations WHERE id=1 AND is_main`).Scan(&panel); err != nil {
			return nodesvc.DesiredAccount{}, fmt.Errorf("panel: %w", err)
		}
	}
	total := 0
	if policy.WireGuardEnabled {
		total = wireguardProfiles(policy)
	}
	profiles := total
	view, err := s.accessResult(ctx, tx, resource, policy)
	if err != nil {
		return nodesvc.DesiredAccount{}, fmt.Errorf("access: %w", err)
	}
	closed := view.Quota || view.Expired
	var elsewhere int
	if err = tx.QueryRow(ctx, `SELECT COALESCE(SUM(sessions),0) FROM remote_sessions WHERE username=$1 AND node_id<>$2`, name, nodeID).Scan(&elsewhere); err != nil {
		return nodesvc.DesiredAccount{}, fmt.Errorf("sessions: %w", err)
	}
	elsewhere += sessioncount.Published(name)
	item := nodesvc.DesiredAccount{Username: name, ResourceID: resource, Open: active && !closed, WireGuardProfiles: profiles, SessionsElsewhere: elsewhere, VolumeRemaining: remainingBytes(policy.VolumeBytes, view.Used), ExpiryUnix: view.Expiry}
	if override, err := s.effectiveSpeedOverrideTx(ctx, tx, resource); err != nil {
		return nodesvc.DesiredAccount{}, fmt.Errorf("tiered_speed: %w", err)
	} else if override != nil {
		item.SpeedKbps = *override
	} else if policy.SpeedKbps != nil && *policy.SpeedKbps > 0 {
		item.SpeedKbps = *policy.SpeedKbps
	}
	item.ConnectionMode = policy.ConnectionMode
	if item.ConnectionMode == "" {
		item.ConnectionMode = "strict"
	}
	if item.ConnectionMode != "unlimited" && policy.MaxConnections != nil && *policy.MaxConnections > 0 {
		item.MaxConnections = int(*policy.MaxConnections)
	}
	if policy.OpenVPNEnabled && installed["openvpn"] {
		item.Protocols = append(item.Protocols, "openvpn")
		if secrets {
			item.OpenVPNPassword, err = s.sealedPassword(ctx, tx, "openvpn", resource, panel)
			if err != nil {
				return nodesvc.DesiredAccount{}, fmt.Errorf("openvpn: %w", err)
			}
		}
	}
	if policy.WireGuardEnabled && installed["wireguard"] && profiles > 0 {
		item.Protocols = append(item.Protocols, "wireguard")
	}
	if policy.AnyConnectEnabled && installed["anyconnect"] {
		item.Protocols = append(item.Protocols, "anyconnect")
		if secrets {
			item.AnyConnectPassword, err = s.sealedPassword(ctx, tx, "anyconnect", resource, panel)
			if err != nil {
				return nodesvc.DesiredAccount{}, fmt.Errorf("anyconnect: %w", err)
			}
		}
	}
	if policy.L2TPEnabled && installed["l2tp"] {
		item.Protocols = append(item.Protocols, "l2tp")
		if secrets {
			item.L2TPPassword, err = s.sealedPassword(ctx, tx, "l2tp", resource, panel)
			if err != nil {
				return nodesvc.DesiredAccount{}, fmt.Errorf("l2tp: %w", err)
			}
		}
	}
	return item, nil
}

func (s *Service) sealedPassword(ctx context.Context, tx pgx.Tx, protocol, resource, panel string) (string, error) {
	switch protocol {
	case "openvpn":
		return s.openOpenVPNAccountPassword(ctx, tx, resource, panel)
	case "anyconnect":
		return s.openAccountPassword(ctx, tx, "ocserv_accounts", resource, panel, s.openOcservPassword)
	default:
		return s.openAccountPassword(ctx, tx, "l2tp_accounts", resource, panel, s.openL2TPPassword)
	}
}

func (s *Service) openOpenVPNAccountPassword(ctx context.Context, tx pgx.Tx, resource, panel string) (string, error) {
	var generation, revision, certificateVersion, passwordVersion int64
	var certificateID, passwordID, keyID string
	var nonce, body []byte
	err := tx.QueryRow(ctx, `SELECT generation, credential_revision, certificate_id::text, certificate_version, password_id::text, password_version, key_id::text, password_nonce, password_ciphertext FROM openvpn_accounts WHERE user_resource_id=$1 AND node_id=$2`, resource, panel).Scan(&generation, &revision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &keyID, &nonce, &body)
	if err != nil {
		return "", err
	}
	defer clear(body)
	var nonceFixed [12]byte
	copy(nonceFixed[:], nonce)
	plain, err := openvpn.OpenPassword(s.openVPNKey, openvpn.Material{
		KeyID: keyID, NodeID: panel, ResourceID: resource, CertificateID: certificateID, PasswordID: passwordID,
		Generation: generation, CredentialRevision: revision, CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: time.Unix(1, 0).UTC(),
	}, openvpn.Sealed{Version: 1, KeyID: keyID, Nonce: nonceFixed, Ciphertext: body})
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return string(plain), nil
}

func (s *Service) openAccountPassword(ctx context.Context, tx pgx.Tx, table, resource, panel string, open func(string, string, string, string, int64, int64, int64, int64, []byte, []byte) ([]byte, error)) (string, error) {
	if table != "ocserv_accounts" && table != "l2tp_accounts" {
		return "", ErrInvalid
	}
	var generation, revision, version, issued int64
	var passwordID, keyID string
	var nonce, body []byte
	query := `SELECT generation, credential_revision, password_id::text, password_version, key_id::text, password_nonce, password_ciphertext, issued_at FROM ocserv_accounts WHERE user_resource_id=$1 AND node_id=$2`
	if table == "l2tp_accounts" {
		query = `SELECT generation, credential_revision, password_id::text, password_version, key_id::text, password_nonce, password_ciphertext, issued_at FROM l2tp_accounts WHERE user_resource_id=$1 AND node_id=$2`
	}
	err := tx.QueryRow(ctx, query, resource, panel).Scan(&generation, &revision, &passwordID, &version, &keyID, &nonce, &body, &issued)
	if err != nil {
		return "", err
	}
	defer clear(body)
	plain, err := open(panel, resource, passwordID, keyID, generation, revision, version, issued, nonce, body)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return string(plain), nil
}

func (s *Service) CloseRemote(ctx context.Context, nodeID int64, username string) {
	if nodeID < 2 || !command.ValidLoginName(username) {
		return
	}
	_ = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var resource string
		var active bool
		var raw []byte
		var nodeUUID string
		var protocols []string
		err := tx.QueryRow(ctx, `SELECT l.node_id::text, n.protocols, u.resource_id::text, u.active, u.policy
FROM remote_nodes n
JOIN user_locations l ON l.id=n.id
JOIN remote_assignments a ON a.node_id=n.id
JOIN user_accounts u ON u.id=a.user_id AND u.username=$2 AND NOT u.deleted
WHERE n.id=$1`, nodeID, username).Scan(&nodeUUID, &protocols, &resource, &active, &raw)
		if err != nil {
			return nil
		}
		var policy users.Policy
		if json.Unmarshal(raw, &policy) != nil {
			return nil
		}
		closed, err := s.accessClosed(ctx, tx, resource, policy)
		if err != nil || !closed {
			return nil
		}
		var pending int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM node_commands WHERE node_id=$1 AND acked_at IS NULL AND kind IN ('account','drop') AND payload->>'username'=$2`, nodeID, username).Scan(&pending); err != nil || pending > 0 {
			return nil
		}
		var latest string
		if err = tx.QueryRow(ctx, `SELECT COALESCE(payload->>'open','') FROM node_commands WHERE node_id=$1 AND kind='account' AND payload->>'username'=$2 ORDER BY id DESC LIMIT 1`, nodeID, username).Scan(&latest); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if latest == "false" {
			return nil
		}
		if _, err = tx.Exec(ctx, `UPDATE remote_nodes SET desired_revision=desired_revision+1, updated_at=clock_timestamp() WHERE id=$1`, nodeID); err != nil {
			return err
		}
		installed := map[string]bool{}
		for _, protocol := range protocols {
			installed[protocol] = true
		}
		account, err := s.desiredAccount(ctx, tx, nodeID, nodeUUID, username, resource, active, policy, installed, true)
		if err != nil {
			return err
		}
		account.Open = false
		return queueCommand(ctx, tx, nodeID, "account", account)
	})
}
