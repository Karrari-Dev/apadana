package wgservice

import (
	"context"
	"encoding/json"

	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

func (s *Service) RotateKey(ctx context.Context, hash [32]byte, op string, id, expectedRevision, nodeID, expectedGeneration, expectedPeerRevision int64) (MutationResult, error) {
	if err := s.ready(ctx, hash); err != nil {
		return MutationResult{}, err
	}
	var main bool
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := s.actorTx(ctx, tx, hash); err != nil {
			return err
		}
		loc, err := s.users.GetLocationTx(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		main = loc.Main
		return nil
	})
	if err != nil {
		return MutationResult{}, serviceError(ctx, err)
	}
	if main {
		return s.Rekey(ctx, hash, op, id, expectedRevision, nodeID, expectedGeneration, expectedPeerRevision)
	}
	return s.rotateRemote(ctx, hash, op, id, expectedRevision, nodeID)
}

func (s *Service) rotateRemote(ctx context.Context, hash [32]byte, op string, id, expectedRevision, nodeID int64) (MutationResult, error) {
	if !wire.ValidID(op) || !publicID(id) || expectedRevision < 1 || nodeID < 2 {
		return MutationResult{}, ErrInvalid
	}
	var account users.Account
	var replay bool
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		if actor.Role != "admin" {
			return ErrForbidden
		}
		account, err = s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if account.Deleted {
			return ErrNotFound
		}
		if account.Revision != expectedRevision {
			return ErrConflict
		}
		if !account.Policy.WireGuardEnabled {
			return ErrNotReady
		}
		loc, err := s.users.GetLocationTx(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if loc.Main || !contains(account.NodeIDs, loc.NodeID) {
			return ErrNotReady
		}
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM node_commands WHERE kind='rekey' AND payload->>'operation'=$1)`, op).Scan(&exists); err != nil {
			return err
		}
		if exists {
			replay = true
			return nil
		}
		body, err := json.Marshal(map[string]string{"username": account.Username, "operation": op})
		if err != nil {
			return ErrStorage
		}
		_, err = tx.Exec(ctx, `INSERT INTO node_commands(node_id, kind, payload) VALUES($1,'rekey',$2::jsonb)`, nodeID, string(body))
		return err
	})
	if err != nil {
		return MutationResult{}, serviceError(ctx, err)
	}
	return MutationResult{Account: account, Replay: replay}, nil
}
