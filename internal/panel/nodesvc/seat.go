package nodesvc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *Service) ReserveSeat(ctx context.Context, credential, username, protocol, instance string) (bool, error) {
	if s == nil || len(credential) != 64 || username == "" || len(username) > 96 || !seatInstance(instance) {
		return false, ErrInvalid
	}
	sum := HashSecret(credential)
	var nodeID int64
	if err := s.pool.QueryRow(ctx, `SELECT id FROM remote_nodes WHERE credential_hash=$1`, sum[:]).Scan(&nodeID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, ErrStorage
	}
	return s.HoldSeat(ctx, nodeID, username, protocol, instance)
}

func (s *Service) ReleaseReserved(ctx context.Context, credential, username, protocol, instance string) error {
	if s == nil || len(credential) != 64 || username == "" || len(username) > 96 || !seatInstance(instance) {
		return ErrInvalid
	}
	sum := HashSecret(credential)
	var nodeID int64
	if err := s.pool.QueryRow(ctx, `SELECT id FROM remote_nodes WHERE credential_hash=$1`, sum[:]).Scan(&nodeID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return ErrStorage
	}
	return s.ReleaseSeat(ctx, nodeID, username, protocol, instance)
}

func (s *Service) HoldSeat(ctx context.Context, nodeID int64, username, protocol, instance string) (bool, error) {
	if s == nil || nodeID < 1 || username == "" || len(username) > 96 || !seatInstance(instance) {
		return false, ErrInvalid
	}
	switch protocol {
	case "openvpn", "wireguard", "anyconnect", "l2tp", "l2tp_ipsec":
	default:
		return false, ErrInvalid
	}
	if protocol == "l2tp" {
		protocol = "l2tp_ipsec"
	}
	var policyRaw []byte
	err := s.pool.QueryRow(ctx, `SELECT u.policy FROM (SELECT resource_id, deleted, policy FROM user_accounts WHERE username=$1 ORDER BY deleted, id LIMIT 1) u
WHERE NOT u.deleted
AND EXISTS(SELECT 1 FROM session_seats WHERE node_id=$2 AND protocol=$3 AND instance_id=$4 AND resource_id=u.resource_id AND username=$1)
AND ($3<>'wireguard' OR NOT EXISTS(SELECT 1 FROM session_seats WHERE node_id=$2 AND protocol='wireguard' AND resource_id=u.resource_id AND username=$1 AND instance_id<>$4))`, username, nodeID, protocol, instance).Scan(&policyRaw)
	if err == nil {
		var policy struct {
			Mode string `json:"connection_mode"`
			Max  *int64 `json:"max_connections"`
		}
		if len(policyRaw) == 0 || json.Unmarshal(policyRaw, &policy) == nil {
			return true, nil
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return false, ErrStorage
	}
	var held bool
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var resource string
		var deleted bool
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT resource_id::text, deleted, policy FROM user_accounts WHERE username=$1 ORDER BY deleted, id FOR UPDATE`, username).Scan(&resource, &deleted, &raw)
		if err != nil {
			return err
		}
		if deleted {
			held = false
			return nil
		}
		var policy struct {
			Mode string `json:"connection_mode"`
			Max  *int64 `json:"max_connections"`
		}
		if len(raw) > 0 && json.Unmarshal(raw, &policy) != nil {
			return ErrStorage
		}
		if policy.Mode == "" {
			policy.Mode = "strict"
		}
		if protocol == "wireguard" {
			var current string
			err = tx.QueryRow(ctx, `SELECT instance_id FROM session_seats WHERE node_id=$1 AND protocol='wireguard' AND resource_id=$2::uuid AND username=$3`, nodeID, resource, username).Scan(&current)
			if err == nil {
				if current != instance {
					if _, err = tx.Exec(ctx, `UPDATE session_seats SET instance_id=$1 WHERE node_id=$2 AND protocol='wireguard' AND resource_id=$3::uuid AND username=$4 AND instance_id=$5`, instance, nodeID, resource, username, current); err != nil {
						return err
					}
				}
				held = true
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM session_seats WHERE node_id=$1 AND protocol=$2 AND instance_id=$3 AND resource_id=$4::uuid AND username=$5)`, nodeID, protocol, instance, resource, username).Scan(&exists); err != nil {
			return err
		}
		if exists {
			held = true
			return nil
		}
		strict := policy.Mode == "strict" && policy.Max != nil && *policy.Max >= 1
		var count int64
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM session_seats WHERE resource_id=$1::uuid`, resource).Scan(&count); err != nil {
			return err
		}
		if strict && count >= *policy.Max {
			held = false
			return nil
		}
		err = tx.QueryRow(ctx, `INSERT INTO session_seats(node_id, protocol, instance_id, resource_id, username) VALUES($1,$2,$3,$4::uuid,$5)
ON CONFLICT (node_id, protocol, instance_id) DO UPDATE
SET resource_id=EXCLUDED.resource_id, username=EXCLUDED.username, created_at=clock_timestamp()
WHERE session_seats.node_id=1 AND session_seats.protocol='openvpn'
  AND EXISTS (SELECT 1 FROM user_accounts old WHERE old.resource_id=session_seats.resource_id AND old.deleted)
RETURNING true`, nodeID, protocol, instance, resource, username).Scan(&held)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `SELECT resource_id::text=$1 AND username=$2 FROM session_seats WHERE node_id=$3 AND protocol=$4 AND instance_id=$5`, resource, username, nodeID, protocol, instance).Scan(&held)
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, ErrStorage
	}
	return held, nil
}

func (s *Service) ReleaseSeat(ctx context.Context, nodeID int64, username, protocol, instance string) error {
	if s == nil || nodeID < 1 || username == "" || len(username) > 96 || !seatInstance(instance) {
		return ErrInvalid
	}
	if protocol == "l2tp" {
		protocol = "l2tp_ipsec"
	}
	if protocol != "openvpn" && protocol != "wireguard" && protocol != "anyconnect" && protocol != "l2tp_ipsec" {
		return ErrInvalid
	}
	if nodeID == 1 && protocol == "openvpn" {
		if err := s.releaseMainOpenVPNSeat(ctx, username, instance); err != nil {
			return ErrStorage
		}
		return nil
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM session_seats WHERE node_id=$1 AND protocol=$2 AND instance_id=$3 AND username=$4`, nodeID, protocol, instance, username)
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (s *Service) releaseMainOpenVPNSeat(ctx context.Context, username, instance string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var resource string
		err := tx.QueryRow(ctx, `SELECT u.resource_id::text FROM user_accounts u
JOIN session_seats s ON s.resource_id=u.resource_id
WHERE s.node_id=1 AND s.protocol='openvpn' AND s.instance_id=$1 AND s.username=$2
FOR UPDATE OF u`, instance, username).Scan(&resource)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `WITH released AS (
 DELETE FROM session_seats
 WHERE node_id=1 AND protocol='openvpn' AND instance_id=$1 AND username=$2 AND resource_id=$3::uuid
 RETURNING instance_id, resource_id
)
INSERT INTO main_openvpn_released_seats(instance_id,resource_id)
SELECT instance_id,resource_id FROM released
ON CONFLICT(instance_id,resource_id) DO UPDATE SET released_at=EXCLUDED.released_at`, instance, username, resource)
		return err
	})
}

func seatInstance(id string) bool {
	if id == "" || len(id) > 64 || strings.Contains(id, ":") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
