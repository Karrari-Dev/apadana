package wgservice

import (
	"context"
	"errors"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
)

func (s *Service) SetUsagePeriodOpener(fn func(context.Context, string, string) ([]postgres.BillingFence, error)) {
	if s == nil {
		return
	}
	s.periodMu.Lock()
	s.openPeriod = fn
	s.periodMu.Unlock()
}

func (s *Service) ResetUsage(ctx context.Context, hash [32]byte, period string, id, expectedRevision int64, reactivate bool) (MutationResult, error) {
	if err := s.ready(ctx, hash); err != nil {
		return MutationResult{}, err
	}
	if !command.ValidID(period) || !publicID(id) || expectedRevision < 1 {
		return MutationResult{}, ErrInvalid
	}
	account, err := s.Get(ctx, hash, id)
	if err != nil {
		return MutationResult{}, err
	}
	if account.Deleted || !command.ValidID(account.ResourceID) {
		return MutationResult{}, ErrNotFound
	}
	var resetOwner string
	err = s.pool.QueryRow(ctx, `SELECT user_id::text FROM usage_reset_fences WHERE operation_id=$1::uuid`, period).Scan(&resetOwner)
	if err == nil {
		if resetOwner != account.ResourceID {
			return MutationResult{}, ErrConflict
		}
		return MutationResult{Account: account, Replay: true}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return MutationResult{}, serviceError(ctx, err)
	}
	if account.Revision != expectedRevision {
		return MutationResult{}, ErrConflict
	}
	s.periodMu.Lock()
	openNode := s.openPeriod
	s.periodMu.Unlock()
	if openNode == nil {
		return MutationResult{}, ErrStorage
	}
	openVPN, cisco := s.rawLive(account.ResourceID)
	err = commitUsagePeriod(ctx, openNode, account.ResourceID, period, s.accounting.OpenBillingPeriod)
	if err != nil {
		return MutationResult{}, err
	}
	if err = s.accounting.SaveLiveResetMark(ctx, account.ResourceID, openVPN, cisco); err != nil {
		if errors.Is(err, accounting.ErrInvalid) {
			return MutationResult{}, ErrInvalid
		}
		return MutationResult{}, serviceError(ctx, err)
	}
	s.rememberResetMark(account.ResourceID, openVPN, cisco)
	if err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		fresh, err := snapshotRemoteBaseline(ctx, tx, account.ID, account.ResourceID, period)
		if err != nil {
			return err
		}
		if !fresh {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM accounting_traffic_days WHERE user_id=$1`, account.ResourceID); err != nil {
			return err
		}
		if err := s.resetUserTieredSpeedTx(ctx, tx, account); err != nil {
			return err
		}
		if !reactivate {
			return nil
		}
		return s.resumeReset(ctx, tx, account)
	}); err != nil {
		return MutationResult{}, serviceError(ctx, err)
	}
	account, err = s.Get(ctx, hash, id)
	if err != nil {
		return MutationResult{}, err
	}
	return MutationResult{Account: account}, nil
}

func snapshotRemoteBaseline(ctx context.Context, tx pgx.Tx, id int64, resource, period string) (bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO usage_reset_fences(operation_id, user_id) VALUES($1::uuid,$2::uuid) ON CONFLICT (operation_id) DO NOTHING`, period, resource)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	_, err = tx.Exec(ctx, `SELECT n.id FROM remote_nodes n
WHERE n.id IN (
 SELECT a.node_id FROM remote_assignments a WHERE a.user_id=$1
 UNION
 SELECT r.node_id FROM remote_usage r JOIN user_accounts u ON u.id=$1 AND NOT u.deleted
  AND (r.owner_id=u.resource_id OR (r.owner_id IS NULL AND r.username=u.username))
 UNION
 SELECT p.node_id FROM remote_usage_protocols p WHERE p.user_id=$2::uuid
) ORDER BY n.id FOR NO KEY UPDATE`, id, resource)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO remote_usage_baselines(user_id, node_id, upload_bytes, download_bytes)
SELECT u.resource_id, r.node_id, r.upload_bytes, r.download_bytes
FROM user_accounts u
JOIN remote_usage r ON (r.owner_id=u.resource_id OR (r.owner_id IS NULL AND r.username=u.username))
WHERE u.id=$1 AND NOT u.deleted
ON CONFLICT (user_id, node_id) DO UPDATE SET upload_bytes=EXCLUDED.upload_bytes, download_bytes=EXCLUDED.download_bytes`, id)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE remote_usage_protocols
SET base_upload_bytes=upload_bytes,base_download_bytes=download_bytes
WHERE user_id=$1::uuid`, resource)
	return err == nil, err
}

func (s *Service) resumeReset(ctx context.Context, tx pgx.Tx, account users.Account) error {
	var hold bool
	var revision int64
	err := tx.QueryRow(ctx, `SELECT reseller_hold, revision FROM user_accounts WHERE id=$1 AND resource_id=$2::uuid AND NOT deleted FOR UPDATE`, account.ID, account.ResourceID).Scan(&hold, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if revision != account.Revision {
		return nil
	}
	view, err := s.accessResult(ctx, tx, account.ResourceID, account.Policy)
	if err != nil {
		return err
	}
	nextActive, nextMark := resumeAfterReset(account.Active, account.Policy.QuotaSuspended, hold, view.Expired)
	if nextActive == account.Active && nextMark == account.Policy.QuotaSuspended {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE user_accounts SET active=$2, policy=jsonb_set(policy, '{quota_suspended}', to_jsonb($3::boolean), true), revision=revision+1, updated_at=clock_timestamp() WHERE id=$1 AND revision=$4 AND NOT deleted AND NOT reseller_hold`, account.ID, nextActive, nextMark, revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return nil
	}
	tag, err = tx.Exec(ctx, `UPDATE wireguard_user_policy_intents p SET account_revision=u.revision FROM user_accounts u WHERE p.user_id=u.resource_id AND u.id=$1`, account.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrStorage
	}
	return nil
}

func commitUsagePeriod(ctx context.Context, openNode func(context.Context, string, string) ([]postgres.BillingFence, error), user, period string, openCentral func(context.Context, string, string, []postgres.BillingFence) error) error {
	if ctx == nil || openNode == nil || openCentral == nil || !command.ValidID(user) || !command.ValidID(period) {
		return ErrInvalid
	}
	fences, err := openNode(ctx, user, period)
	if err != nil {
		return serviceError(ctx, err)
	}
	if len(fences) > 256 {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(fences))
	for _, fence := range fences {
		if fence.Lifetime == "" || len(fence.Lifetime) > 256 || !fence.Fence.Valid() || seen[fence.Lifetime] {
			return ErrInvalid
		}
		seen[fence.Lifetime] = true
	}
	err = openCentral(ctx, user, period, fences)
	if errors.Is(err, postgres.ErrBillingConflict) {
		return ErrConflict
	}
	if errors.Is(err, postgres.ErrAccountingInvariant) {
		return ErrNotReady
	}
	return serviceError(ctx, err)
}
