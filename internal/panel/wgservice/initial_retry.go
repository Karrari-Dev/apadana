package wgservice

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *Service) RetryCreate(ctx context.Context, hash [32]byte, operation string, id, expectedRevision, nodeID, generation, peerRevision int64) (MutationResult, error) {
	return s.retryCreate(ctx, hash, operation, id, expectedRevision, nodeID, generation, peerRevision, "")
}

func (s *Service) RequeueDeadCreates(ctx context.Context, hash [32]byte, ids []int64, done map[string]struct{}) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if done == nil {
		done = map[string]struct{}{}
	}
	type deadCreate struct {
		id, revision int64
		command      string
	}
	var pending []deadCreate
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT user_id,account_revision,command_id::text FROM wireguard_initial_retry_targets WHERE retryable AND user_id=ANY($1::bigint[])`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item deadCreate
			if err = rows.Scan(&item.id, &item.revision, &item.command); err != nil {
				return err
			}
			pending = append(pending, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	requeued := make([]string, 0, len(pending))
	for _, item := range pending {
		if _, seen := done[item.command]; seen {
			continue
		}
		operation, opErr := randomUUID()
		if opErr != nil {
			return requeued, opErr
		}
		_, err = s.retryCreate(ctx, hash, operation, item.id, item.revision, 1, 1, 1, item.command)
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			return requeued, err
		}
		done[item.command] = struct{}{}
		requeued = append(requeued, item.command)
	}
	return requeued, nil
}

func (s *Service) retryCreate(ctx context.Context, hash [32]byte, operation string, id, expectedRevision, nodeID, generation, peerRevision int64, commandID string) (MutationResult, error) {
	if err := s.ready(ctx, hash); err != nil {
		return MutationResult{}, err
	}
	c := actionControl{OperationID: operation, Kind: "retry", UserID: id, ExpectedRevision: expectedRevision, NodeID: nodeID, ExpectedGeneration: generation, ExpectedPeerRevision: peerRevision}
	raw, err := encodeControl(c)
	if err != nil {
		return MutationResult{}, err
	}
	r := mutationRequest{control: c, raw: raw}
	var result MutationResult
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.authenticateTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		user, err := s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		replay, found, err := s.actionReplay(ctx, tx, actor.ID, r)
		if err != nil {
			return err
		}
		if found {
			result = replay
			return nil
		}
		if user.Revision != expectedRevision || user.Deleted || !enabled(user.Intent) || nodeID != 1 || generation != 1 || peerRevision != 1 {
			return ErrConflict
		}
		var node, resource, cmd string
		query := `SELECT node_id::text,resource_id::text,command_id::text FROM wireguard_initial_retry_targets WHERE user_id=$1 AND account_revision=$2 AND retryable AND ($3='' OR command_id::text=$3)`
		err = tx.QueryRow(ctx, query, id, expectedRevision, commandID).Scan(&node, &resource, &cmd)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		p, err := s.wg.GetTx(ctx, tx, node, resource)
		if err != nil {
			return err
		}
		if p.Command.ID != cmd || p.Generation != generation || p.Revision != peerRevision || p.State != "pending" {
			return ErrConflict
		}
		proof := actionProofs{parents: []string{}, parentDigests: [][]byte{}, futures: []string{}, futureDigests: [][]byte{}, futureParents: []string{}}
		if err = s.wg.VerifyProvisionHistoryTx(ctx, tx, cmd); err != nil {
			return err
		}
		if err = addParent(&proof, p); err != nil {
			return err
		}
		if err = s.recordAction(ctx, tx, actor.ID, r, proof); err != nil {
			return err
		}
		result = MutationResult{Account: user}
		return ctx.Err()
	})
	if err != nil {
		return MutationResult{}, serviceError(ctx, err)
	}
	return result, nil
}
