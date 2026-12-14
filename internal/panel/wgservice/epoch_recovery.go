package wgservice

import (
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/platform/postgres"
	"context"
	"github.com/jackc/pgx/v5"
)

func (s *Service) RecoverNativeEpoch(ctx context.Context, node string, digest [32]byte) (postgres.WGNativeEpochRecoveryResult, error) {
	if s == nil || s.pool == nil || s.wg == nil || s.users == nil || s.box == nil || ctx == nil || !command.ValidID(node) || digest == ([32]byte{}) {
		return postgres.WGNativeEpochRecoveryResult{}, ErrInvalid
	}
	if _, ok := s.interfaces[node]; !ok {
		return postgres.WGNativeEpochRecoveryResult{}, ErrNotReady
	}
	var plan postgres.WGNativeEpochRecoveryPlan
	e := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var e error
		plan, e = s.wg.NativeEpochRecoveryPlanTx(ctx, tx, node, digest)
		return e
	})
	if e != nil {
		return postgres.WGNativeEpochRecoveryResult{}, serviceError(ctx, e)
	}
	out := postgres.WGNativeEpochRecoveryResult{EventDigest: digest, ContinuityVersion: plan.ContinuityVersion, Outcome: plan.Outcome, Placement: plan.Placement}
	if plan.Outcome != "recoverable" {
		return out, nil
	}

	if plan.ContinuityVersion != wgepoch.KnownContinuityVersion || plan.Fence.ContinuityVersion != plan.ContinuityVersion {
		return postgres.WGNativeEpochRecoveryResult{}, ErrStorage
	}

	before := plan.Placement
	snapshot := mutationSnapshot{placements: []placementIntent{{node: node, peer: before.ResourceID, action: "resume", before: &before, pskEnvelope: plan.PSKEnvelope, privateEnvelope: plan.PrivateEnvelope}}}
	if e = s.prepareMutation(ctx, &snapshot); e != nil {
		return out, serviceError(ctx, e)
	}
	prepared := snapshot.placements[0].prepared
	e = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		current, e := s.wg.NativeEpochRecoveryPlanTx(ctx, tx, node, digest)
		if e != nil {
			return e
		}
		if current.Outcome != "recoverable" {
			out = postgres.WGNativeEpochRecoveryResult{EventDigest: digest, ContinuityVersion: current.ContinuityVersion, Outcome: current.Outcome, Placement: current.Placement}
			return nil
		}
		if current.ContinuityVersion != wgepoch.KnownContinuityVersion || current.ContinuityVersion != plan.ContinuityVersion || current.Fence != plan.Fence || !samePlacement(current.Placement, plan.Placement) {
			return ErrConflict
		}
		account, e := s.users.GetTx(ctx, tx, plan.AccountID)
		if e != nil {
			return e
		}
		if account.ResourceID != plan.UserID || account.Revision != plan.Fence.AccountRevision || !enabled(account.Intent) {
			return ErrConflict
		}
		policy, e := s.managedSnapshot(ctx, tx, account, prepared, &current.Placement, "")
		if e != nil {
			return e
		}
		out, e = s.wg.RecoverNativeEpochTx(ctx, tx, node, digest, plan.Fence, prepared, policy)
		return e
	})
	if e != nil {
		return postgres.WGNativeEpochRecoveryResult{}, serviceError(ctx, e)
	}
	return out, nil
}
