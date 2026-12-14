package wgdispatch

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

type FirstUsePump struct{ state *firstUsePumpState }
type firstUsePumpState struct {
	pool   *pgxpool.Pool
	store  *postgres.WireGuardStore
	client *wgipc.Client
	node   string
	busy   atomic.Bool
}

func (FirstUsePump) String() string               { return "wgdispatch.FirstUsePump[redacted]" }
func (p FirstUsePump) GoString() string           { return p.String() }
func (p FirstUsePump) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, p.String()) }
func NewFirstUsePump(pool *pgxpool.Pool, store *postgres.WireGuardStore, client *wgipc.Client, node string) (*FirstUsePump, error) {
	if pool == nil || store == nil || client == nil || !command.ValidID(node) {
		return nil, ErrInvalid
	}
	return &FirstUsePump{state: &firstUsePumpState{pool: pool, store: store, client: client, node: node}}, nil
}
func (p *FirstUsePump) Flush(ctx context.Context) (int, error) {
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
	facts, e := s.client.PendingFirstUseBatch(short, wgpolicy.MaxFirstUseBatch)
	if e != nil {
		return 0, dispatchError(ctx, e, ErrTransport)
	}
	if len(facts) == 0 {
		return 0, nil
	}
	if len(facts) > wgpolicy.MaxFirstUseBatch {
		return 0, ErrTransport
	}
	want, e := firstUseDigests(s.node, facts)
	if e != nil {
		return 0, e
	}
	tx, e := s.pool.Begin(short)
	if e != nil {
		return 0, dispatchError(ctx, e, ErrStorage)
	}
	defer func() { _ = tx.Rollback(short) }()
	receipts, e := s.store.RecordFirstUseBatchTx(short, tx, s.node, facts)
	if e != nil {
		return 0, dispatchError(ctx, e, ErrStorage)
	}
	if !sameFirstUseReceipts(want, receipts) {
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
	if e = s.client.AcknowledgeFirstUseBatch(short, want); e != nil {
		return 0, dispatchError(ctx, e, ErrTransport)
	}
	return len(want), nil
}
func firstUseDigests(node string, facts []wgpolicy.FirstUseEvidence) ([][32]byte, error) {
	if !command.ValidID(node) || len(facts) < 1 || len(facts) > wgpolicy.MaxFirstUseBatch {
		return nil, ErrTransport
	}
	out := make([][32]byte, len(facts))
	seen := map[string]bool{}
	for i, f := range facts {
		raw, d, e := wgpolicy.CanonicalFirstUse(f)
		clear(raw)
		if e != nil || f.NodeID != node || seen[f.UserID] {
			return nil, ErrTransport
		}
		seen[f.UserID] = true
		out[i] = d
	}
	return out, nil
}
func sameFirstUseReceipts(want, got [][32]byte) bool {
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if want[i] != got[i] {
			return false
		}
	}
	return true
}
