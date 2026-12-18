package wgservice

import (
	"context"
	"errors"
	"sync"

	"github.com/jackc/pgx/v5"
)

type ShopSession struct {
	ID                   int64
	Pending              bool
	OpenVPN, Cisco, L2TP string
}

var (
	shopSessionCursor int64
	shopSessionMu     sync.Mutex
	shopHoldCursor    int64
	shopHoldMu        sync.Mutex
)

func (s *Service) EnforceShop(ctx context.Context) error {
	if s == nil || s.pool == nil || s.users == nil || s.wg == nil {
		return nil
	}
	var ids []int64
	shopHoldMu.Lock()
	after := shopHoldCursor
	shopHoldMu.Unlock()
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT u.id FROM user_accounts u
JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.is_current
JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
WHERE NOT u.deleted AND NOT u.active AND (u.reseller_hold OR u.policy->>'quota_suspended'='true') AND p.state='active' AND u.id > $1
ORDER BY u.id LIMIT 32`, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return serviceError(ctx, err)
	}
	next := int64(0)
	if len(ids) == 32 {
		next = ids[len(ids)-1]
	}
	shopHoldMu.Lock()
	shopHoldCursor = next
	shopHoldMu.Unlock()
	var first error
	for _, id := range ids {
		if err = s.suspendHeld(ctx, id); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (s *Service) suspendHeld(ctx context.Context, id int64) error {
	op, err := randomUUID()
	if err != nil {
		return ErrStorage
	}
	var request mutationRequest
	var snapshot mutationSnapshot
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, err := s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		var held bool
		if err = tx.QueryRow(ctx, `SELECT NOT active AND (reseller_hold OR policy->>'quota_suspended'='true') AND NOT deleted FROM user_accounts WHERE id=$1`, id).Scan(&held); err != nil {
			return err
		}
		if !held {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT b.node_id::text, b.peer_resource_id::text FROM user_wireguard_bindings b
JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
WHERE b.user_resource_id=$1 AND b.is_current AND p.state='active'
ORDER BY b.node_id, b.peer_resource_id`, current.ResourceID)
		if err != nil {
			return err
		}
		type ref struct{ node, peer string }
		var refs []ref
		for rows.Next() {
			var item ref
			if err = rows.Scan(&item.node, &item.peer); err != nil {
				rows.Close()
				return err
			}
			refs = append(refs, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		snapshot = mutationSnapshot{before: current, after: current.Intent, placements: []placementIntent{}}
		for _, item := range refs {
			peer, err := s.wg.GetTx(ctx, tx, item.node, item.peer)
			if err != nil {
				return err
			}
			if peer.State != "active" {
				continue
			}
			loss, err := s.wg.NativeEpochLossStateTx(ctx, tx, item.node, item.peer, peer.Generation)
			if err != nil {
				return err
			}
			copy := peer
			action := "suspend"
			if loss != "" {
				action = "epoch_suspend"
			}
			snapshot.placements = append(snapshot.placements, placementIntent{node: item.node, peer: item.peer, action: action, before: &copy})
		}
		if !placementWork(snapshot) {
			return nil
		}
		control := actionControl{OperationID: op, Kind: "hold", UserID: current.ID, ExpectedRevision: current.Revision}
		raw, err := encodeControl(control)
		if err != nil {
			return err
		}
		request = mutationRequest{control: control, raw: raw}
		return nil
	})
	if err != nil || !placementWork(snapshot) {
		if errors.Is(err, ErrConflict) {
			return nil
		}
		return serviceError(ctx, err)
	}
	if err = s.prepareMutation(ctx, &snapshot); err != nil {
		return serviceError(ctx, err)
	}
	return serviceError(ctx, s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, err := s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		var held bool
		if err = tx.QueryRow(ctx, `SELECT NOT active AND (reseller_hold OR policy->>'quota_suspended'='true') AND NOT deleted FROM user_accounts WHERE id=$1`, id).Scan(&held); err != nil {
			return err
		}
		if !held || current.Revision != snapshot.before.Revision {
			return ErrConflict
		}
		if err = s.recheckPlacements(ctx, tx, current, snapshot); err != nil {
			return err
		}
		if err = s.ensureDesiredPolicy(ctx, tx, current); err != nil {
			return err
		}
		proof, err := s.applyPlacements(ctx, tx, current, snapshot)
		if err != nil {
			return err
		}
		return s.recordAction(ctx, tx, current.OwnerID, request, proof)
	}))
}

func (s *Service) ConfirmLocalRevocations(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	if s == nil || s.pool == nil || len(ids) > 64 {
		return ErrInvalid
	}
	_, err := s.pool.Exec(ctx, `UPDATE user_accounts SET local_revoke_pending=false WHERE id=ANY($1::bigint[]) AND local_revoke_pending AND deleted`, ids)
	return serviceError(ctx, err)
}

func (s *Service) ShopSessions(ctx context.Context) ([]ShopSession, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	shopSessionMu.Lock()
	cursor := shopSessionCursor
	shopSessionMu.Unlock()
	rows, err := s.pool.Query(ctx, `SELECT u.id, u.resource_id::text, u.username, u.local_revoke_pending,
(COALESCE((u.policy->>'openvpn_enabled')::boolean, false) AND (u.local_revoke_pending OR NOT u.active))
	OR (EXISTS (SELECT 1 FROM openvpn_accounts a WHERE a.user_resource_id = u.resource_id)
		AND (u.local_revoke_pending OR NOT u.active OR NOT COALESCE((u.policy->>'openvpn_enabled')::boolean, false))),
(COALESCE((u.policy->>'anyconnect_enabled')::boolean, false) AND (u.local_revoke_pending OR NOT u.active))
	OR (EXISTS (SELECT 1 FROM ocserv_accounts a WHERE a.user_resource_id = u.resource_id)
		AND (u.local_revoke_pending OR NOT u.active OR NOT COALESCE((u.policy->>'anyconnect_enabled')::boolean, false))),
(COALESCE((u.policy->>'l2tp_enabled')::boolean, false) AND (u.local_revoke_pending OR NOT u.active))
	OR (EXISTS (SELECT 1 FROM l2tp_accounts a WHERE a.user_resource_id = u.resource_id)
		AND (u.local_revoke_pending OR NOT u.active OR NOT COALESCE((u.policy->>'l2tp_enabled')::boolean, false)))
FROM user_accounts u
WHERE u.id > $1
AND (
	((u.local_revoke_pending OR (NOT u.deleted AND NOT u.active))
		AND (COALESCE((u.policy->>'openvpn_enabled')::boolean, false)
			OR COALESCE((u.policy->>'anyconnect_enabled')::boolean, false)
			OR COALESCE((u.policy->>'l2tp_enabled')::boolean, false)
			OR EXISTS (SELECT 1 FROM openvpn_accounts a WHERE a.user_resource_id = u.resource_id)
			OR EXISTS (SELECT 1 FROM ocserv_accounts a WHERE a.user_resource_id = u.resource_id)
			OR EXISTS (SELECT 1 FROM l2tp_accounts a WHERE a.user_resource_id = u.resource_id)))
	OR (NOT u.deleted AND u.active
		AND ((NOT COALESCE((u.policy->>'openvpn_enabled')::boolean, false) AND EXISTS (SELECT 1 FROM openvpn_accounts a WHERE a.user_resource_id = u.resource_id))
			OR (NOT COALESCE((u.policy->>'anyconnect_enabled')::boolean, false) AND EXISTS (SELECT 1 FROM ocserv_accounts a WHERE a.user_resource_id = u.resource_id))
			OR (NOT COALESCE((u.policy->>'l2tp_enabled')::boolean, false) AND EXISTS (SELECT 1 FROM l2tp_accounts a WHERE a.user_resource_id = u.resource_id))))
)
ORDER BY u.id LIMIT 64`, cursor)
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	defer rows.Close()
	out := []ShopSession{}
	for rows.Next() {
		var item ShopSession
		var openvpn, cisco, l2tp bool
		var resource, username string
		if err = rows.Scan(&item.ID, &resource, &username, &item.Pending, &openvpn, &cisco, &l2tp); err != nil {
			return nil, serviceError(ctx, err)
		}
		if openvpn {
			item.OpenVPN = resource
		}
		if cisco {
			item.Cisco = username
		}
		if l2tp {
			item.L2TP = username
		}
		out = append(out, item)
	}
	if err = rows.Err(); err != nil {
		return nil, serviceError(ctx, err)
	}
	next := int64(0)
	if len(out) == 64 {
		next = out[len(out)-1].ID
	}
	shopSessionMu.Lock()
	shopSessionCursor = next
	shopSessionMu.Unlock()
	return out, nil
}
