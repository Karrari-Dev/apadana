package wgdispatch

import (
	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/postgres"
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"sync/atomic"
	"time"
)

type EpochRecoveryPump struct{ state *epochRecoveryPumpState }
type epochRecoveryPumpState struct {
	pool    *pgxpool.Pool
	store   *postgres.WireGuardStore
	service *wgservice.Service
	client  *wgipc.Client
	node    string
	busy    atomic.Bool
}

func (EpochRecoveryPump) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgdispatch.EpochRecoveryPump[redacted]")
}
func NewEpochRecoveryPump(pool *pgxpool.Pool, store *postgres.WireGuardStore, service *wgservice.Service, client *wgipc.Client, node string) (*EpochRecoveryPump, error) {
	if pool == nil || store == nil || service == nil || client == nil || !command.ValidID(node) {
		return nil, ErrInvalid
	}
	return &EpochRecoveryPump{state: &epochRecoveryPumpState{pool: pool, store: store, service: service, client: client, node: node}}, nil
}

func (p *EpochRecoveryPump) Flush(ctx context.Context) (int, error) {
	if p == nil || p.state == nil || ctx == nil {
		return 0, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	s := p.state
	if !s.busy.CompareAndSwap(false, true) {
		return 0, ErrBusy
	}
	defer s.busy.Store(false)
	if s.client.AuthenticatedNode() != s.node {
		return 0, ErrDenied
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	facts, e := s.client.PendingNativeEpochLossBatch(short, wgepoch.MaxLossBatch)
	if e != nil {
		return 0, dispatchError(ctx, e, ErrTransport)
	}
	acknowledged := 0
	if len(facts) > 0 {
		want, e := epochLossDigests(s.node, facts)
		if e != nil {
			return 0, e
		}
		tx, e := s.pool.Begin(short)
		if e != nil {
			return 0, dispatchError(ctx, e, ErrStorage)
		}
		defer func() { _ = tx.Rollback(short) }()
		got, e := s.store.RecordNativeEpochLossBatchTx(short, tx, s.node, facts)
		if e != nil {
			return 0, dispatchError(ctx, e, ErrStorage)
		}
		if !sameFirstUseReceipts(want, got) {
			return 0, ErrStorage
		}
		if e = tx.Commit(short); e != nil {
			return 0, dispatchError(ctx, e, ErrStorage)
		}
		if e = short.Err(); e != nil {
			return 0, e
		}
		if s.client.AuthenticatedNode() != s.node {
			return 0, ErrDenied
		}
		if e = s.client.AcknowledgeNativeEpochLossBatch(short, want); e != nil {
			return 0, dispatchError(ctx, e, ErrTransport)
		}
		acknowledged = len(want)
	}

	tx, e := s.pool.Begin(short)
	if e != nil {
		return acknowledged, dispatchError(ctx, e, ErrStorage)
	}
	if _, e = s.store.FinalizeNativeEpochClosuresTx(short, tx, s.node, wgepoch.MaxLossBatch); e != nil {
		_ = tx.Rollback(short)
		return acknowledged, dispatchError(ctx, e, ErrStorage)
	}
	pending, e := s.store.PendingNativeEpochRecoveriesTx(short, tx, s.node, wgepoch.MaxLossBatch)
	if e != nil {
		_ = tx.Rollback(short)
		return acknowledged, dispatchError(ctx, e, ErrStorage)
	}
	if e = tx.Commit(short); e != nil {
		return acknowledged, dispatchError(ctx, e, ErrStorage)
	}
	for _, d := range pending {
		if e = short.Err(); e != nil {
			return acknowledged, e
		}
		if s.client.AuthenticatedNode() != s.node {
			return acknowledged, ErrDenied
		}
		if _, e = s.service.RecoverNativeEpoch(short, s.node, d); e != nil {
			return acknowledged, dispatchError(ctx, e, ErrStorage)
		}
	}
	return acknowledged, nil
}
func epochLossDigests(node string, facts []wgepoch.EpochLoss) ([][32]byte, error) {
	if !command.ValidID(node) || len(facts) < 1 || len(facts) > wgepoch.MaxLossBatch {
		return nil, ErrTransport
	}
	out := make([][32]byte, len(facts))
	seen := map[string]bool{}
	for i, f := range facts {
		raw, d, e := wgepoch.CanonicalLoss(f)
		clear(raw)
		if e != nil || f.OldEpoch.NodeID != node || seen[f.Resource.ResourceID] {
			return nil, ErrTransport
		}
		seen[f.Resource.ResourceID] = true
		out[i] = d
	}
	return out, nil
}
