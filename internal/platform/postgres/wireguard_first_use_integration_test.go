package postgres

import (
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"testing"
)

func firstUseUnitFact() wgpolicy.FirstUseEvidence {
	return wgpolicy.FirstUseEvidence{Version: 1, NodeID: testNode, CommandID: cancelOperation(9990), UserID: cancelUserResource, ResourceID: command(1).ResourceID, MeterEpoch: policyEpoch, Lifetime: command(1).ID, Generation: 1, CommandRevision: 2, PolicyRevision: 1, ObservedUnix: 1794300000, CommandDigest: [32]byte{1}, PolicyDigest: [32]byte{2}, Sample: accounting.Sample{Lifetime: command(1).ID, Sequence: 2, UploadBytes: 10, DownloadBytes: 20}}
}
func TestWGFirstUseInputBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	ctx := context.Background()
	fact := firstUseUnitFact()
	for _, tc := range []struct {
		name  string
		node  string
		facts []wgpolicy.FirstUseEvidence
	}{{"empty", testNode, nil}, {"node", "", []wgpolicy.FirstUseEvidence{fact}}, {"invalid", testNode, []wgpolicy.FirstUseEvidence{{}}}, {"duplicate-user", testNode, []wgpolicy.FirstUseEvidence{fact, fact}}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := s.RecordFirstUseBatchTx(ctx, forbiddenSecretTx{}, tc.node, tc.facts); !errors.Is(e, ErrWGInvalid) {
				t.Fatal("invalid evidence reached SQL")
			}
		})
	}
}
func firstUsePG(t *testing.T) (*cancelPGFixture, WGPlacement, wgpolicy.FirstUseEvidence) {
	t.Helper()
	f := cancelPGSetup(t)
	wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	template := policyTemplate()
	template.ExpiryMode = "first_connection"
	template.FirstObservedDays = 2
	p, policy := policyUpgrade(t, f, cancelOperation(9991), template)
	_, digest, e := normalize(p.Command)
	if e != nil {
		t.Fatal("fixture command invalid")
	}
	var sum [32]byte
	copy(sum[:], digest)
	fact := wgpolicy.FirstUseEvidence{Version: 1, NodeID: testNode, CommandID: p.Command.ID, UserID: cancelUserResource, ResourceID: p.ResourceID, MeterEpoch: policyEpoch, Lifetime: f.intent.CommandID, Generation: 1, CommandRevision: p.Revision, PolicyRevision: policy.Spec().Revision, ObservedUnix: 1794300000, CommandDigest: sum, PolicyDigest: policy.Digest(), Sample: accounting.Sample{Lifetime: f.intent.CommandID, Sequence: 2, UploadBytes: 10, DownloadBytes: 20}}
	return f, p, fact
}
func firstUseIngest(t *testing.T, f *cancelPGFixture, s accounting.Sample) {
	t.Helper()
	if _, e := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{s}); e != nil {
		t.Fatal("synthetic native checkpoint failed", e)
	}
}
func firstUseApply(t *testing.T, f *cancelPGFixture, fact wgpolicy.FirstUseEvidence) error {
	t.Helper()
	return pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		ids, e := f.store.RecordFirstUseBatchTx(f.ctx, tx, testNode, []wgpolicy.FirstUseEvidence{fact})
		if e == nil {
			_, d, er := wgpolicy.CanonicalFirstUse(fact)
			if er != nil || len(ids) != 1 || ids[0] != d {
				t.Fatal("ACK did not bind exact canonical evidence")
			}
		}
		return e
	})
}
func firstUseRead(t *testing.T, f *cancelPGFixture) int64 {
	t.Helper()
	var first int64
	if f.pool.QueryRow(f.ctx, `SELECT first_observed_unix FROM wireguard_user_meters WHERE user_id=$1 AND meter_epoch=$2`, cancelUserResource, policyEpoch).Scan(&first) != nil {
		t.Fatal("fixture meter unavailable")
	}
	return first
}

func TestWGFirstUsePGCommitExactReplayAndCoalescedCheckpoint(t *testing.T) {
	for _, mode := range []string{"exact", "coalesced", "terminal", "before-central-command-ack"} {
		t.Run(mode, func(t *testing.T) {
			f, _, fact := firstUsePG(t)
			sample := fact.Sample
			if mode == "coalesced" || mode == "terminal" {
				sample.Sequence++
				sample.UploadBytes += 5
				sample.DownloadBytes += 8
				sample.Terminal = mode == "terminal"
			}
			if mode != "before-central-command-ack" {
				wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
			}
			firstUseIngest(t, f, sample)
			if e := firstUseApply(t, f, fact); e != nil {
				t.Fatal("genuine historical metric evidence rejected", e)
			}
			if firstUseRead(t, f) != fact.ObservedUnix {
				t.Fatal("once-only first timestamp not durable")
			}
			var xmin string
			if f.pool.QueryRow(f.ctx, `SELECT xmin::text FROM wireguard_user_meters WHERE user_id=$1`, fact.UserID).Scan(&xmin) != nil {
				t.Fatal("cannot pin meter replay")
			}
			if e := firstUseApply(t, f, fact); e != nil {
				t.Fatal("lost ACK exact retry failed", e)
			}
			var after string
			_ = f.pool.QueryRow(f.ctx, `SELECT xmin::text FROM wireguard_user_meters WHERE user_id=$1`, fact.UserID).Scan(&after)
			if after != xmin {
				t.Fatal("replay rewrote first meter")
			}
		})
	}
}
func TestWGFirstUsePGRollbackNeverAcknowledgesDurableFirst(t *testing.T) {
	f, _, fact := firstUsePG(t)
	firstUseIngest(t, f, fact.Sample)
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal("fixture tx unavailable")
	}
	ids, e := f.store.RecordFirstUseBatchTx(f.ctx, tx, testNode, []wgpolicy.FirstUseEvidence{fact})
	if e != nil || len(ids) != 1 {
		t.Fatal("provisional evidence rejected", e)
	}
	if tx.Rollback(f.ctx) != nil || firstUseRead(t, f) != 0 {
		t.Fatal("rollback retained provisional first use")
	}
	if e = firstUseApply(t, f, fact); e != nil {
		t.Fatal("retry after rollback failed", e)
	}
}
func TestWGFirstUsePGRejectsUnprovenOrConflictingEvidence(t *testing.T) {
	for _, name := range []string{"uncommitted-counter", "causal-future-sequence", "causal-greater-bytes", "same-sequence-different-terminal", "command-digest", "policy-digest", "policy-revision", "epoch", "first-conflict"} {
		t.Run(name, func(t *testing.T) {
			f, _, fact := firstUsePG(t)
			if name != "uncommitted-counter" {
				firstUseIngest(t, f, fact.Sample)
			}
			switch name {
			case "causal-future-sequence":
				fact.Sample.Sequence++
			case "causal-greater-bytes":
				fact.Sample.UploadBytes++
			case "same-sequence-different-terminal":
				fact.Sample.Terminal = true
			case "command-digest":
				fact.CommandDigest[0] ^= 1
			case "policy-digest":
				fact.PolicyDigest[0] ^= 1
			case "policy-revision":
				fact.PolicyRevision++
			case "epoch":
				fact.MeterEpoch = cancelOperation(9998)
			case "first-conflict":
				if e := firstUseApply(t, f, fact); e != nil {
					t.Fatal("first fixture failed", e)
				}
				fact.ObservedUnix++
			}
			before := firstUseRead(t, f)
			if e := firstUseApply(t, f, fact); e == nil {
				t.Fatal("unsupported timestamp or causal history acknowledged")
			}
			if firstUseRead(t, f) != before {
				t.Fatal("rejected evidence changed/extended first timestamp")
			}
		})
	}
}
func TestWGFirstUsePGDelayedGenerationAfterResumeAndDelete(t *testing.T) {
	for _, mode := range []string{"resume", "rekey", "delete"} {
		t.Run(mode, func(t *testing.T) {
			f, _, fact := firstUsePG(t)
			active := wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
			firstUseIngest(t, f, fact.Sample)
			if mode == "rekey" {
				next := wgRekeyIntent(t, active, f.intent, f.box, cancelOperation(9980))
				if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					if _, e := f.store.RekeyTx(f.ctx, tx, next, cancelOperation(9981), active.Generation, active.Revision); e != nil {
						return e
					}
					return dispatchRegister(f.ctx, f.pool, tx, next.CommandID, cancelUserResource)
				}); e != nil {
					t.Fatal("synthetic rekey failed", e)
				}
				wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
				wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
			} else {
				wgSuspend(t, f.store, f.pool, f.ctx, active, cancelOperation(9982))
				disabled := wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
				if mode == "resume" {
					next := wgResumeIntent(t, f.store, f.ctx, disabled, f.intent, f.box, cancelOperation(9983))
					if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
						if _, e := f.store.ResumeTx(f.ctx, tx, next, disabled.Generation, disabled.Revision); e != nil {
							return e
						}
						return dispatchRegister(f.ctx, f.pool, tx, next.CommandID, cancelUserResource)
					}); e != nil {
						t.Fatal("synthetic resume failed", e)
					}
					wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
				} else {
					if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
						_, e := f.store.RemoveVersionTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(9984), disabled.Generation, disabled.Revision)
						return e
					}); e != nil {
						t.Fatal("synthetic delete failed", e)
					}
				}
			}
			if e := firstUseApply(t, f, fact); e != nil || firstUseRead(t, f) != fact.ObservedUnix {
				t.Fatal("delayed genuine old lifetime was rejected or reset", e)
			}
		})
	}
}
