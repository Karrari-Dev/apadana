package wgservice

import (
	"context"
	"errors"
	"log"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
)

func (s *Service) RebaseLocalPolicies(ctx context.Context, node string, marks []journal.Highwater) (int, error) {
	if s == nil || ctx == nil {
		return 0, ErrStorage
	}
	rebased := 0
	var failed error
	for _, m := range marks {
		if err := ctx.Err(); err != nil {
			return rebased, err
		}
		done, err := s.rebaseLocalPolicy(ctx, node, m)
		if errors.Is(err, postgres.ErrWGNotFound) {
			continue
		}
		if err != nil {
			log.Printf("wireguard rebase node=%s resource=%s generation=%d revision=%d: %v", node, m.ResourceID, m.Generation, m.Revision, err)
			failed = errors.Join(failed, err)
			continue
		}
		if done {
			rebased++
		}
	}
	if rebased > 0 {
		log.Printf("wireguard rebase node=%s peers=%d above the node journal", node, rebased)
	}
	return rebased, failed
}

func (s *Service) rebaseLocalPolicy(ctx context.Context, node string, m journal.Highwater) (bool, error) {
	id, err := randomUUID()
	if err != nil {
		return false, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	build := func(b postgres.WGPolicyBinding) (wgpolicy.Snapshot, error) {
		a, err := s.users.GetByResourceTx(ctx, tx, b.UserID)
		if err != nil {
			return wgpolicy.Snapshot{}, err
		}
		template, err := s.readDesiredTemplate(ctx, tx, a)
		if err != nil {
			return wgpolicy.Snapshot{}, err
		}
		return s.wg.BuildPolicyTx(ctx, tx, b, template)
	}
	_, done, err := s.wg.RebasePolicyTx(ctx, tx, id, node, m.ResourceID, m.CommandID, m.Generation, m.Revision, m.PolicyRevision, build)
	if err != nil || !done {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
