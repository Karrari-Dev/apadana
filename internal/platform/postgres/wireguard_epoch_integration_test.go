package postgres

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"github.com/jackc/pgx/v5"
)

func epochPG(t *testing.T, template wgpolicy.Spec) (*cancelPGFixture, WGPlacement, wgepoch.EpochLoss) {
	t.Helper()
	f := cancelPGSetup(t)
	wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	p, _ := policyUpgrade(t, f, cancelOperation(14001), template)
	p = wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	sample := accounting.Sample{Lifetime: f.intent.CommandID, Sequence: 2, UploadBytes: 10, DownloadBytes: 20}
	firstUseIngest(t, f, sample)
	return f, p, epochFact(t, f, p, sample)
}
func epochFact(t *testing.T, f *cancelPGFixture, p WGPlacement, sample accounting.Sample) wgepoch.EpochLoss {
	t.Helper()
	var digest [32]byte
	_, sum, e := normalize(p.Command)
	if e != nil {
		t.Fatal("fixture command")
	}
	copy(digest[:], sum)
	return wgepoch.EpochLoss{Version: 1, RecoveryID: cancelOperation(14002), OldEpoch: wgepoch.NativeEpoch{Version: 1, NodeID: testNode, InterfaceID: wgInterfaceID, EpochID: cancelOperation(14003), BootID: cancelOperation(14004), InterfaceIndex: 7, InterfaceIdentity: [32]byte{17}}, CurrentBootID: cancelOperation(14005), Tail: "unknown", Resource: wgepoch.Resource{ResourceID: p.ResourceID, Generation: p.Generation, PublicKey: p.PublicKey, AddressIPv4: p.AddressIPv4.String(), CredentialRevision: p.CredentialRevision, PSKRefID: p.PSKRef.ID, PSKRefVersion: p.PSKRef.Version, PeerState: "active", Command: wgepoch.CommandProof{ID: p.Command.ID, Revision: p.Revision, Operation: "ensure", State: "completed", Digest: digest}, Counter: &wgepoch.CounterEvidence{UserID: cancelUserResource, Baseline: accounting.Sample{Lifetime: f.intent.CommandID, Sequence: 1}, Latest: sample, Acknowledged: sample}, Policy: &wgepoch.PolicyProof{CommandID: p.Command.ID, CommandRevision: p.Revision, CommandDigest: digest, CanonicalPolicy: p.Policy.Canonical()}, MeterEpoch: policyEpoch, KnownUploadBytes: sample.UploadBytes, KnownDownloadBytes: sample.DownloadBytes}}
}
func epochRecord(t *testing.T, f *cancelPGFixture, fact wgepoch.EpochLoss) ([32]byte, error) {
	t.Helper()
	_, digest, e := wgepoch.CanonicalLoss(fact)
	if e != nil {
		t.Fatal("invalid synthetic loss shape")
	}
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		got, e := f.store.RecordNativeEpochLossBatchTx(f.ctx, tx, testNode, []wgepoch.EpochLoss{fact})
		if e == nil && (len(got) != 1 || got[0] != digest) {
			t.Fatal("loss ACK wrong digest")
		}
		return e
	})
	return digest, e
}
func epochPlan(t *testing.T, f *cancelPGFixture, d [32]byte) WGNativeEpochRecoveryPlan {
	t.Helper()
	var p WGNativeEpochRecoveryPlan
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var e error
		p, e = f.store.NativeEpochRecoveryPlanTx(f.ctx, tx, testNode, d)
		return e
	})
	if e != nil {
		t.Fatal("recovery plan", e)
	}
	return p
}
func epochRecover(t *testing.T, f *cancelPGFixture, plan WGNativeEpochRecoveryPlan) (WGNativeEpochRecoveryResult, WGProvision, error) {
	t.Helper()
	intent := wgResumeIntent(t, f.store, f.ctx, plan.Placement, f.intent, f.box, cancelOperation(14006))
	var out WGNativeEpochRecoveryResult
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		old := plan.Placement.Policy.Spec()
		old.Generation = intent.Generation
		old.Revision++
		old.Lifetime = intent.CommandID
		old.KnownSpentUpload = 0
		old.KnownSpentDownload = 0
		policy, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: plan.UserID, NodeID: testNode, ResourceID: intent.ResourceID, Lifetime: intent.CommandID, MeterEpoch: policyEpoch, Generation: intent.Generation, Revision: old.Revision}, old)
		if e != nil {
			return e
		}
		out, e = f.store.RecoverNativeEpochTx(f.ctx, tx, testNode, plan.EventDigest, plan.Fence, intent, policy)
		return e
	})
	return out, intent, e
}
func TestWGEpochLossPGRecordReplayAndRollback(t *testing.T) {
	for _, mode := range []string{"exact-replay", "rollback", "counter-not-drained", "first-use-not-drained"} {
		t.Run(mode, func(t *testing.T) {
			template := policyTemplate()
			if mode == "first-use-not-drained" {
				template.ExpiryMode = "first_connection"
				template.FirstObservedDays = 2
			}
			f, p, fact := epochPG(t, template)
			if mode == "counter-not-drained" {
				fact.Resource.Counter.Latest.Sequence++
				fact.Resource.Counter.Latest.UploadBytes++
				fact.Resource.KnownUploadBytes++
			}
			if mode == "first-use-not-drained" {
				fact.Resource.FirstObservedUnix = 1794300000
				fact.Resource.FirstUse = &wgpolicy.FirstUseEvidence{Version: 1, NodeID: testNode, CommandID: p.Command.ID, UserID: cancelUserResource, ResourceID: p.ResourceID, MeterEpoch: policyEpoch, Lifetime: f.intent.CommandID, Generation: 1, CommandRevision: p.Revision, PolicyRevision: p.Policy.Spec().Revision, ObservedUnix: fact.Resource.FirstObservedUnix, CommandDigest: fact.Resource.Command.Digest, PolicyDigest: p.Policy.Digest(), Sample: fact.Resource.Counter.Latest}
			}
			if mode == "rollback" {
				tx, e := f.pool.Begin(f.ctx)
				if e != nil {
					t.Fatal("tx")
				}
				got, e := f.store.RecordNativeEpochLossBatchTx(f.ctx, tx, testNode, []wgepoch.EpochLoss{fact})
				if e != nil || len(got) != 1 {
					t.Fatal("provisional record", e)
				}
				_ = tx.Rollback(f.ctx)
				var n int
				if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM wireguard_native_epoch_losses`).Scan(&n) != nil || n != 0 {
					t.Fatal("loss survived rollback")
				}
				return
			}
			d, e := epochRecord(t, f, fact)
			if strings.Contains(mode, "not-drained") {
				if !errors.Is(e, ErrWGEpochDrain) {
					t.Fatal("uncommitted drain was acknowledged", e)
				}
				return
			}
			if e != nil {
				t.Fatal("record", e)
			}
			var xmin string
			_ = f.pool.QueryRow(f.ctx, `SELECT xmin::text FROM wireguard_native_epoch_losses WHERE digest=$1`, d[:]).Scan(&xmin)
			if _, e = epochRecord(t, f, fact); e != nil {
				t.Fatal("exact replay", e)
			}
			var after string
			_ = f.pool.QueryRow(f.ctx, `SELECT xmin::text FROM wireguard_native_epoch_losses WHERE digest=$1`, d[:]).Scan(&after)
			if xmin != after {
				t.Fatal("replay rewrote loss")
			}
			var terminal bool
			_ = f.pool.QueryRow(f.ctx, `SELECT terminal FROM accounting_lifetimes WHERE lifetime=$1`, f.intent.CommandID).Scan(&terminal)
			if terminal {
				t.Fatal("unknown loss forged terminal")
			}
		})
	}
}
func TestWGEpochRecoveryPGSameIdentityAndHistoricalReplay(t *testing.T) {
	f, old, fact := epochPG(t, policyTemplate())
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal("record", e)
	}
	plan := epochPlan(t, f, d)
	if plan.Outcome != "recoverable" {
		t.Fatal("unlimited safe policy blocked")
	}
	result, intent, e := epochRecover(t, f, plan)
	if e != nil {
		t.Fatal("recover", e)
	}
	p := result.Placement
	if result.Outcome != "queued" || p.Generation != old.Generation+1 || p.Revision != 1 || p.State != "pending" || p.PublicKey != old.PublicKey || p.AddressIPv4 != old.AddressIPv4 || p.CredentialRevision != old.CredentialRevision || p.Policy.Spec().MeterEpoch != policyEpoch || p.Policy.Spec().KnownSpentUpload != 10 || p.Policy.Spec().KnownSpentDownload != 20 {
		t.Fatal("recovery changed identity/floors or fabricated active")
	}

	a, e := f.box.Open(f.intent.PSKBinding, f.intent.PSKEnvelope)
	if e != nil {
		t.Fatal("old PSK")
	}
	b, e := f.box.Open(intent.PSKBinding, intent.PSKEnvelope)
	if e != nil {
		clear(a[:])
		t.Fatal("new PSK")
	}
	same := sha256.Sum256(a[:]) == sha256.Sum256(b[:])
	clear(a[:])
	clear(b[:])
	if !same {
		t.Fatal("PSK changed")
	}
	a, e = f.box.Open(f.intent.PrivateBinding, f.intent.PrivateEnvelope)
	if e != nil {
		t.Fatal("old private")
	}
	b, e = f.box.Open(intent.PrivateBinding, intent.PrivateEnvelope)
	if e != nil {
		clear(a[:])
		t.Fatal("new private")
	}
	same = sha256.Sum256(a[:]) == sha256.Sum256(b[:])
	clear(a[:])
	clear(b[:])
	if !same {
		t.Fatal("private changed")
	}
	wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	if epochPlan(t, f, d).Outcome != "replay" {
		t.Fatal("lost response not replay")
	}
	var total int64
	_ = f.pool.QueryRow(f.ctx, `SELECT upload_bytes+download_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`, cancelUserResource).Scan(&total)
	if total != 30 {
		t.Fatal("recovery erased/doubled known usage")
	}
}
func TestWGEpochLossPGCurrentDesiredOutcomesAndQueueFence(t *testing.T) {
	for _, mode := range []string{"disabled-user", "deleted-user", "pending-remove", "finite-quota", "unknown-first"} {
		t.Run(mode, func(t *testing.T) {
			template := policyTemplate()
			if mode == "finite-quota" {
				n := int64(1000)
				template.VolumeBytes = &n
			}
			if mode == "unknown-first" {
				template.ExpiryMode = "first_connection"
				template.FirstObservedDays = 1
			}
			f, p, fact := epochPG(t, template)
			var leased Delivery
			switch mode {
			case "disabled-user":
				_, _ = f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=false WHERE resource_id=$1`, cancelUserResource)
			case "deleted-user":
				_, _ = f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=false,deleted=true WHERE resource_id=$1`, cancelUserResource)
			case "pending-remove":
				e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					_, e := f.store.RemoveVersionTx(f.ctx, tx, testNode, p.ResourceID, cancelOperation(14007), p.Generation, p.Revision)
					return e
				})
				if e != nil {
					t.Fatal("remove fixture", e)
				}
				leased = wgClaimOne(t, f.pool, f.ctx, testNode)
			}
			d, e := epochRecord(t, f, fact)
			if e != nil {
				t.Fatal("record closed outcome", e)
			}
			plan := epochPlan(t, f, d)
			if mode == "finite-quota" || mode == "unknown-first" {
				if plan.Outcome != "recoverable" || plan.ContinuityVersion != wgepoch.KnownContinuityVersion {
					t.Fatal("owner-known continuity incorrectly blocked", plan.Outcome)
				}
			} else if plan.Outcome == "recoverable" || plan.Outcome == "replay" {
				t.Fatal("negative desired state became eligible")
			}
			if mode == "pending-remove" {
				e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.CompleteTx(f.ctx, tx, leased); return e })
				if !errors.Is(e, ErrWGConflict) {
					t.Fatal("stale old native ACK allowed", e)
				}
				var state string
				_ = f.pool.QueryRow(f.ctx, `SELECT state FROM sync_commands WHERE id=$1`, leased.ID).Scan(&state)
				if state != "superseded" {
					t.Fatal("old queue was endlessly claimable or falsely applied")
				}
			}
			var terminal bool
			_ = f.pool.QueryRow(f.ctx, `SELECT terminal FROM accounting_lifetimes WHERE lifetime=$1`, f.intent.CommandID).Scan(&terminal)
			if terminal {
				t.Fatal("loss generated terminal")
			}
		})
	}
}
func TestWGEpochLossPGKnownPolicyAndOldGenerationGuards(t *testing.T) {
	for _, mode := range []string{"finite-policy", "first-use-policy", "old-dispatch", "same-generation-ensure", "same-generation-remove"} {
		t.Run(mode, func(t *testing.T) {
			f, p, fact := epochPG(t, policyTemplate())
			d, e := epochRecord(t, f, fact)
			_ = d
			if e != nil {
				t.Fatal("record", e)
			}
			e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				switch mode {
				case "finite-policy", "first-use-policy":
					q := policyTemplate()
					if mode == "finite-policy" {
						n := int64(1000)
						q.VolumeBytes = &n
					} else {
						q.ExpiryMode = "first_connection"
						q.FirstObservedDays = 2
					}
					_, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: p.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: policyEpoch, Generation: 1, Revision: 2}, q)
					return e
				case "same-generation-remove":
					_, e := f.store.RemoveVersionTx(f.ctx, tx, testNode, p.ResourceID, cancelOperation(14019), p.Generation, p.Revision)
					return e
				case "old-dispatch":
					_, e := f.store.DispatchMaterialTx(f.ctx, tx, Delivery{Command: p.Command, Digest: fact.Resource.Command.Digest[:], LeaseToken: cancelOperation(14008), LeaseUntil: time.Now().Add(time.Minute), Attempts: 1})
					return e
				default:
					q := p.Policy.Spec()
					q.Revision++
					policy, e := wgpolicy.New(q)
					if e != nil {
						return e
					}
					_, e = f.store.UpdatePolicyTx(f.ctx, tx, cancelOperation(14009), 1, p.Revision, p.Policy.Spec().Revision, policy)
					return e
				}
			})
			if mode == "finite-policy" || mode == "first-use-policy" {
				if e != nil {
					t.Fatal("known-history policy metadata rejected", e)
				}
			} else if e == nil {
				t.Fatal("old lost-generation effect fence bypassed")
			}
		})
	}
}
func TestWGEpochLossPGConflictsAndConcurrency(t *testing.T) {
	for _, mode := range []string{"exact-concurrent", "different-recovery-id", "tampered-history", "immutable-row"} {
		t.Run(mode, func(t *testing.T) {
			f, _, fact := epochPG(t, policyTemplate())
			if mode == "exact-concurrent" {
				var group sync.WaitGroup
				errs := make(chan error, 2)
				for i := 0; i < 2; i++ {
					group.Add(1)
					go func() { defer group.Done(); _, e := epochRecord(t, f, fact); errs <- e }()
				}
				group.Wait()
				close(errs)
				for e := range errs {
					if e != nil {
						t.Fatal("concurrent exact replay", e)
					}
				}
				return
			}
			d, e := epochRecord(t, f, fact)
			if e != nil {
				t.Fatal("record", e)
			}
			switch mode {
			case "different-recovery-id":
				fact.RecoveryID = cancelOperation(14010)
				if _, e = epochRecord(t, f, fact); e == nil {
					t.Fatal("same old epoch created another recovery")
				}
			case "tampered-history":
				fact.OldEpoch.EpochID = cancelOperation(14011)
				fact.Resource.Command.Digest[0] ^= 1
				fact.Resource.Policy.CommandDigest = fact.Resource.Command.Digest
				if _, e = epochRecord(t, f, fact); e == nil {
					t.Fatal("unproven history accepted")
				}
			case "immutable-row":
				if _, e = f.pool.Exec(f.ctx, `DELETE FROM wireguard_native_epoch_losses WHERE digest=$1`, d[:]); e == nil {
					t.Fatal("loss deleted")
				}
			}
		})
	}
}
func TestWGEpochLossPGDriverErrorSanitized(t *testing.T) {
	f, _, fact := epochPG(t, policyTemplate())
	_, e := f.pool.Exec(f.ctx, `ALTER TABLE wireguard_native_epoch_losses RENAME TO fixture_unavailable_epoch`)
	if e != nil {
		t.Fatal("rename fixture")
	}
	_, e = epochRecord(t, f, fact)
	if !errors.Is(e, ErrWGStorage) || strings.Contains(fmt.Sprint(e), "fixture_unavailable_epoch") {
		t.Fatal("driver error leaked or misclassified", e)
	}
}

func TestWGEpochRecoveryPGPreservesGenuineFirstUse(t *testing.T) {
	template := policyTemplate()
	template.ExpiryMode = "first_connection"
	template.FirstObservedDays = 2
	f, p, fact := epochPG(t, template)
	first := wgpolicy.FirstUseEvidence{Version: 1, NodeID: testNode, CommandID: p.Command.ID, UserID: cancelUserResource, ResourceID: p.ResourceID, MeterEpoch: policyEpoch, Lifetime: f.intent.CommandID, Generation: 1, CommandRevision: p.Revision, PolicyRevision: p.Policy.Spec().Revision, ObservedUnix: 1794300000, CommandDigest: fact.Resource.Command.Digest, PolicyDigest: p.Policy.Digest(), Sample: fact.Resource.Counter.Latest}
	if e := firstUseApply(t, f, first); e != nil {
		t.Fatal("first drain", e)
	}
	fact.Resource.FirstObservedUnix = first.ObservedUnix
	fact.Resource.FirstUse = &first
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal("record known first", e)
	}
	result, _, e := epochRecover(t, f, epochPlan(t, f, d))
	if e != nil || result.Outcome != "queued" {
		t.Fatal("known first recovery", e)
	}
	policy := result.Placement.Policy.Spec()
	if policy.FirstObservedUnix != first.ObservedUnix || policy.DeadlineUnix != first.ObservedUnix+2*86400 {
		t.Fatal("restart extended/restarted first-use expiry")
	}
}
func TestWGEpochLossPGFrozenFlightAndCoalescedDrain(t *testing.T) {
	f, _, fact := epochPG(t, policyTemplate())
	flight := fact.Resource.Counter.Latest
	fact.Resource.Counter.Acknowledged = fact.Resource.Counter.Baseline
	fact.Resource.Counter.FrozenFlight = &flight
	fact.Resource.Counter.Latest.Sequence++
	fact.Resource.Counter.Latest.UploadBytes += 2
	fact.Resource.KnownUploadBytes += 2
	current := fact.Resource.Counter.Latest
	current.Sequence++
	current.UploadBytes += 3
	firstUseIngest(t, f, current)
	if _, e := epochRecord(t, f, fact); e != nil {
		t.Fatal("captured frozen flight/coalesced checkpoint rejected", e)
	}
	var actual int64
	_ = f.pool.QueryRow(f.ctx, `SELECT upload_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`, cancelUserResource).Scan(&actual)
	if actual != current.UploadBytes {
		t.Fatal("loss record credited floor/flight twice")
	}
}
func TestWGEpochLossPGRecoveryCASRollbackAndDatabaseGuards(t *testing.T) {
	for _, mode := range []string{"stale-account-cas", "rollback", "raw-policy-bypass", "raw-old-native-ack"} {
		t.Run(mode, func(t *testing.T) {
			f, p, fact := epochPG(t, policyTemplate())
			d, e := epochRecord(t, f, fact)
			if e != nil {
				t.Fatal("record", e)
			}
			plan := epochPlan(t, f, d)
			if mode == "raw-old-native-ack" {
				_, e = f.pool.Exec(f.ctx, `UPDATE sync_commands SET state='queued',completed_lease_token=NULL WHERE id=$1`, p.Command.ID)
				if e != nil {
					t.Fatal("fixture queued history")
				}
				_, e = f.pool.Exec(f.ctx, `UPDATE sync_commands SET state='applied' WHERE id=$1`, p.Command.ID)
				if e == nil {
					t.Fatal("raw old applied bypassed loss fence")
				}
				return
			}
			if mode == "raw-policy-bypass" {
				_, e = f.pool.Exec(f.ctx, `UPDATE wireguard_accounting_gaps SET status='resolved' WHERE loss_digest=$1`, d[:])
				if e == nil {
					t.Fatal("gap resolved without explicit proof contract")
				}
				return
			}
			intent := wgResumeIntent(t, f.store, f.ctx, plan.Placement, f.intent, f.box, cancelOperation(14020))
			tx, e := f.pool.Begin(f.ctx)
			if e != nil {
				t.Fatal("tx")
			}
			defer tx.Rollback(f.ctx)
			template := policyTemplate()
			policy, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: plan.UserID, NodeID: testNode, ResourceID: p.ResourceID, Lifetime: intent.CommandID, MeterEpoch: policyEpoch, Generation: 2, Revision: 2}, template)
			if e != nil {
				t.Fatal("build", e)
			}
			fence := plan.Fence
			if mode == "stale-account-cas" {
				fence.AccountRevision++
			}
			out, e := f.store.RecoverNativeEpochTx(f.ctx, tx, testNode, d, fence, intent, policy)
			if mode == "stale-account-cas" {
				if !errors.Is(e, ErrWGConflict) {
					t.Fatal("stale recovery allowed", e)
				}
				return
			}
			if e != nil || out.Outcome != "queued" {
				t.Fatal("provisional recovery", e)
			}
			_ = tx.Rollback(f.ctx)
			if epochPlan(t, f, d).Outcome != "recoverable" {
				t.Fatal("rollback retained recovery")
			}
			var n int
			_ = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM protocol_secrets`).Scan(&n)
			if n != 2 {
				t.Fatal("rollback retained re-sealed secret")
			}
		})
	}
}

func TestWGEpochRecoveryPGDeferredGuardUsesJSONOperationInput(t *testing.T) {
	f, _, fact := epochPG(t, policyTemplate())
	var column, kind string
	e := f.pool.QueryRow(f.ctx, `SELECT pg_typeof(input_json)::text,input_json::jsonb->>'kind' FROM wireguard_operations WHERE id=$1`, fact.Resource.Command.ID).Scan(&column, &kind)
	if e != nil || column != "json" || kind != "policy" {
		t.Fatal("operation input type/cast fixture", e)
	}
	var payloadType string
	var same bool
	e = f.pool.QueryRow(f.ctx, `SELECT pg_typeof(c.payload)::text, (c.payload::jsonb->'public_key') IS NOT DISTINCT FROM (c.payload::jsonb->'public_key') FROM sync_commands c WHERE c.id=$1`, fact.Resource.Command.ID).Scan(&payloadType, &same)
	if e != nil || payloadType != "json" || !same {
		t.Fatal("JSON payload requires typed jsonb identity comparison", e)
	}
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal("record", e)
	}
	out, _, e := epochRecover(t, f, epochPlan(t, f, d))
	if e != nil || out.Outcome != "queued" {
		t.Fatal("deferred JSON-typed recovery guard rejected actual COMMIT", e)
	}
}
