package postgres

import (
	"bytes"
	"errors"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func continuityMeterState(t *testing.T, f *cancelPGFixture) []byte {
	t.Helper()
	var raw []byte
	e := f.pool.QueryRow(f.ctx, `SELECT jsonb_build_object('totals',to_jsonb(t),'meter',to_jsonb(m),'old_lifetime',to_jsonb(a))::text FROM accounting_protocol_totals t JOIN wireguard_user_meters m ON m.user_id=t.user_id JOIN accounting_lifetimes a ON a.user_id=t.user_id AND a.lifetime=$2 WHERE t.user_id=$1 AND t.protocol='wireguard'`, cancelUserResource, f.intent.CommandID).Scan(&raw)
	if e != nil {
		t.Fatal("retained meter snapshot unavailable", e)
	}
	return raw
}

func continuityRecover(t *testing.T, f *cancelPGFixture, old WGPlacement, fact wgepoch.EpochLoss) (WGNativeEpochRecoveryResult, WGProvision) {
	t.Helper()
	before := continuityMeterState(t, f)
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal("genuine known history record", e)
	}
	plan := epochPlan(t, f, d)
	if plan.Outcome != "recoverable" || plan.ContinuityVersion != wgepoch.KnownContinuityVersion || plan.Fence.ContinuityVersion != wgepoch.KnownContinuityVersion {
		t.Fatal("known continuity plan unavailable")
	}
	out, intent, e := epochRecover(t, f, plan)
	if e != nil || out.Outcome != "queued" || out.ContinuityVersion != wgepoch.KnownContinuityVersion {
		t.Fatal("known continuity queue transaction", e)
	}
	if !bytes.Equal(before, continuityMeterState(t, f)) {
		t.Fatal("recovery reset/changed cumulative genuine usage or first observation")
	}
	if out.Placement.Generation != old.Generation+1 || out.Placement.PublicKey != old.PublicKey || out.Placement.AddressIPv4 != old.AddressIPv4 || out.Placement.CredentialRevision != old.CredentialRevision || out.Placement.Policy.Spec().MeterEpoch != old.Policy.Spec().MeterEpoch {
		t.Fatal("known continuity changed retained identity/meter")
	}
	for _, pair := range []struct {
		oldBinding, newBinding   secretbox.Binding
		oldEnvelope, newEnvelope secretbox.Envelope
	}{
		{f.intent.PSKBinding, intent.PSKBinding, f.intent.PSKEnvelope, intent.PSKEnvelope},
		{f.intent.PrivateBinding, intent.PrivateBinding, f.intent.PrivateEnvelope, intent.PrivateEnvelope},
	} {
		a, e := f.box.Open(pair.oldBinding, pair.oldEnvelope)
		if e != nil {
			t.Fatal("old synthetic material", e)
		}
		b, e := f.box.Open(pair.newBinding, pair.newEnvelope)
		equal := e == nil && a == b
		clear(a[:])
		clear(b[:])
		if !equal {
			t.Fatal("continuity changed synthetic material")
		}
	}
	return out, intent
}

func TestWGKnownContinuityPGFiniteKnownTotals(t *testing.T) {
	p := policyTemplate()
	limit := int64(1000)
	p.VolumeBytes = &limit
	f, old, fact := epochPG(t, p)
	out, _ := continuityRecover(t, f, old, fact)
	s := out.Placement.Policy.Spec()
	if s.VolumeBytes == nil || *s.VolumeBytes != limit || s.KnownSpentUpload != 10 || s.KnownSpentDownload != 20 {
		t.Fatal("known quota/floors changed")
	}
	var version int64
	if e := f.pool.QueryRow(f.ctx, `SELECT continuity_version FROM wireguard_native_epoch_recoveries WHERE command_id=$1`, out.Placement.Command.ID).Scan(&version); e != nil || version != 1 {
		t.Fatal("immutable continuity witness missing", e)
	}
}

func TestWGKnownContinuityPGExhaustedQuotaNotIncreased(t *testing.T) {
	p := policyTemplate()
	limit := int64(25)
	p.VolumeBytes = &limit
	f, old, fact := epochPG(t, p)
	out, _ := continuityRecover(t, f, old, fact)
	exhausted, e := out.Placement.Policy.QuotaReached(10, 20)
	if e != nil || !exhausted || *out.Placement.Policy.Spec().VolumeBytes != limit {
		t.Fatal("reboot granted additional allowance")
	}
}

func TestWGKnownContinuityPGUnknownFirstAwaitsNewEvidence(t *testing.T) {
	p := policyTemplate()
	p.ExpiryMode = "first_connection"
	p.FirstObservedDays = 2
	f, old, fact := epochPG(t, p)
	out, _ := continuityRecover(t, f, old, fact)
	if firstUseRead(t, f) != 0 || out.Placement.Policy.Spec().FirstObservedUnix != 0 || out.Placement.Policy.Spec().DeadlineUnix != 0 {
		t.Fatal("recovery invented first observation/deadline")
	}
	var uncertain bool
	if e := f.pool.QueryRow(f.ctx, `SELECT first_use_uncertain FROM wireguard_accounting_gaps WHERE user_id=$1`, cancelUserResource).Scan(&uncertain); e != nil || !uncertain {
		t.Fatal("historical uncertainty hidden", e)
	}
}

func TestWGKnownContinuityPGFixedDeadlinePreserved(t *testing.T) {
	p := policyTemplate()
	p.ExpiryMode = "fixed"
	p.DeadlineUnix = 1794500000
	f, old, fact := epochPG(t, p)
	out, _ := continuityRecover(t, f, old, fact)
	if out.Placement.Policy.Spec().DeadlineUnix != p.DeadlineUnix {
		t.Fatal("fixed deadline extended")
	}
}

func TestWGKnownContinuityPGDurationDeadlinePreserved(t *testing.T) {
	p := policyTemplate()
	p.ExpiryMode = "duration_days"
	p.DeadlineUnix = 1794500000
	f, old, fact := epochPG(t, p)
	out, _ := continuityRecover(t, f, old, fact)
	if out.Placement.Policy.Spec().DeadlineUnix != p.DeadlineUnix {
		t.Fatal("duration anchor/deadline restarted")
	}
}

func TestWGKnownContinuityPGVersionWitnessCASAndSQL(t *testing.T) {
	f, _, fact := epochPG(t, policyTemplate())
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal(e)
	}
	plan := epochPlan(t, f, d)
	intent := wgResumeIntent(t, f.store, f.ctx, plan.Placement, f.intent, f.box, cancelOperation(18010))
	before := continuityMeterState(t, f)
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		p, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: plan.UserID, NodeID: testNode, ResourceID: intent.ResourceID, Lifetime: intent.CommandID, MeterEpoch: policyEpoch, Generation: 2, Revision: 2}, policyTemplate())
		if e != nil {
			return e
		}
		bad := plan.Fence
		bad.ContinuityVersion = 0
		_, e = f.store.RecoverNativeEpochTx(f.ctx, tx, testNode, d, bad, intent, p)
		return e
	})
	if !errors.Is(e, ErrWGConflict) || !bytes.Equal(before, continuityMeterState(t, f)) {
		t.Fatal("version fence ignored", e)
	}
	out, _, e := epochRecover(t, f, plan)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(f.ctx, `UPDATE wireguard_native_epoch_recoveries SET continuity_version=0 WHERE command_id=$1`, out.Placement.Command.ID); e == nil {
		t.Fatal("version witness was mutable")
	}

	other, old, otherFact := epochPG(t, policyTemplate())
	loss, e := epochRecord(t, other, otherFact)
	if e != nil {
		t.Fatal(e)
	}
	e = continuitySeedLegacyRecovery(t, other, old, loss)
	var pgError *pgconn.PgError
	if !errors.As(e, &pgError) || pgError.Code != "23514" || pgError.Message != "wireguard epoch recovery lacks exact lineage" {
		t.Fatal("new legacy0 witness was not rejected by the exact deferred guard", e)
	}
	var rows int
	if e = other.pool.QueryRow(other.ctx, `SELECT count(*) FROM wireguard_native_epoch_recoveries`).Scan(&rows); e != nil || rows != 0 {
		t.Fatal("rejected new legacy witness survived rollback", e)
	}
}

func TestWGKnownContinuityPGForgedFloorRejected(t *testing.T) {
	f, _, fact := epochPG(t, policyTemplate())
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal(e)
	}
	plan := epochPlan(t, f, d)
	intent := wgResumeIntent(t, f.store, f.ctx, plan.Placement, f.intent, f.box, cancelOperation(18011))
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		p := plan.Placement.Policy.Spec()
		p.Generation++
		p.Revision++
		p.Lifetime = intent.CommandID
		p.KnownSpentUpload = 0
		p.KnownSpentDownload = 0
		s, e := wgpolicy.New(p)
		if e != nil {
			return e
		}
		_, e = f.store.RecoverNativeEpochTx(f.ctx, tx, testNode, d, plan.Fence, intent, s)
		return e
	})
	if e == nil {
		t.Fatal("known continuity accepted forged cumulative floors")
	}
}

func TestWGKnownContinuityPGUnknownPolicyClosed(t *testing.T) {
	f, _, fact := epochPG(t, policyTemplate())
	fact.Resource.Policy = nil
	fact.Resource.MeterEpoch = ""
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal(e)
	}
	if plan := epochPlan(t, f, d); plan.Outcome != "blocked_gap" {
		t.Fatal("unknown retained policy recovered")
	}
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		ids, e := f.store.PendingNativeEpochRecoveriesTx(f.ctx, tx, testNode, 4)
		if e == nil && len(ids) != 0 {
			t.Fatal("incomplete history poisons recovery queue")
		}
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestWGKnownContinuityPGOldLossReplayAfterNewFirst(t *testing.T) {
	p := policyTemplate()
	p.ExpiryMode = "first_connection"
	p.FirstObservedDays = 2
	f, old, fact := epochPG(t, p)
	out, _ := continuityRecover(t, f, old, fact)
	fresh := wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	sample := accounting.Sample{Lifetime: fresh.Command.ID, Sequence: 2, UploadBytes: 7, DownloadBytes: 9}
	firstUseIngest(t, f, sample)
	_, sum, e := normalize(fresh.Command)
	if e != nil {
		t.Fatal(e)
	}
	var digest [32]byte
	copy(digest[:], sum)
	event := wgpolicy.FirstUseEvidence{Version: 1, NodeID: testNode, CommandID: fresh.Command.ID, UserID: cancelUserResource, ResourceID: fresh.ResourceID, MeterEpoch: policyEpoch, Lifetime: fresh.Command.ID, Generation: fresh.Generation, CommandRevision: fresh.Revision, PolicyRevision: fresh.Policy.Spec().Revision, ObservedUnix: 1794400000, CommandDigest: digest, PolicyDigest: fresh.Policy.Digest(), Sample: sample}
	if e = firstUseApply(t, f, event); e != nil {
		t.Fatal("actual new-lifetime first-known evidence", e)
	}
	if firstUseRead(t, f) != event.ObservedUnix {
		t.Fatal("first known not persisted")
	}
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal("old loss replay after first known", e)
	}
	plan := epochPlan(t, f, d)
	if plan.Outcome != "replay" || plan.Placement.Command.ID != out.Placement.Command.ID || firstUseRead(t, f) != event.ObservedUnix {
		t.Fatal("old replay regressed first/current identity")
	}
	var up, down int64
	if e = f.pool.QueryRow(f.ctx, `SELECT upload_bytes,download_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`, cancelUserResource).Scan(&up, &down); e != nil || up != 17 || down != 29 {
		t.Fatal("reboot reset or double-credited genuine usage", e)
	}
}

func continuitySeedLegacyRecovery(t *testing.T, f *cancelPGFixture, old WGPlacement, d [32]byte) error {
	t.Helper()
	intent := wgResumeIntent(t, f.store, f.ctx, old, f.intent, f.box, cancelOperation(14006))
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		p, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: old.ResourceID, Lifetime: intent.CommandID, MeterEpoch: policyEpoch, Generation: 2, Revision: 2}, policyTemplate())
		if e != nil {
			return e
		}
		for _, v := range []struct {
			b secretbox.Binding
			e secretbox.Envelope
		}{{intent.PSKBinding, intent.PSKEnvelope}, {intent.PrivateBinding, intent.PrivateEnvelope}} {
			if e = f.store.secrets.PutTx(f.ctx, tx, v.b, v.e); e != nil {
				return e
			}
		}
		fresh := old
		fresh.Generation = 2
		fresh.Revision = 1
		fresh.State = "pending"
		fresh.PSKRef.Version++
		fresh.PrivateRef.Version++
		fresh.Policy = p
		fresh.Command, e = wgCommand(fresh, intent.CommandID, "ensure")
		if e != nil {
			return e
		}
		if _, e = PublishTx(f.ctx, tx, fresh.Command); e != nil {
			return e
		}
		if _, e = tx.Exec(f.ctx, `INSERT INTO wireguard_native_epoch_recoveries(loss_digest,command_id,node_id,resource_id,old_generation,old_revision,new_generation,account_revision)VALUES($1,$2,$3,$4,1,$5,2,1)`, d[:], intent.CommandID, testNode, old.ResourceID, old.Revision); e != nil {
			return e
		}
		if _, e = NewAccountingStore(f.pool).RegisterLifetimeBatchTx(f.ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: intent.CommandID, NodeID: testNode, UserID: cancelUserResource, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: intent.CommandID, Sequence: 1}}}); e != nil {
			return e
		}
		if _, e = tx.Exec(f.ctx, `UPDATE wireguard_placements SET generation=2,revision=1,state='pending',psk_version=$3,private_version=$4,command_id=$5 WHERE node_id=$1 AND resource_id=$2`, testNode, old.ResourceID, intent.PSKBinding.Version, intent.PrivateBinding.Version, intent.CommandID); e != nil {
			return e
		}
		sp := p.Spec()
		in := wgOperationInput{Kind: "recover_epoch", OperationID: intent.CommandID, NodeID: testNode, ResourceID: old.ResourceID, ExpectedGeneration: 1, ExpectedRevision: old.Revision, Intent: &intent, Policy: &sp, EpochLossDigest: &d}
		raw, sum, e := encodeWGOperation(in)
		if e != nil {
			return e
		}
		if bytes.Contains(raw, []byte("continuity_policy_version")) {
			return errors.New("legacy fixture gained new field")
		}
		if _, e = tx.Exec(f.ctx, `INSERT INTO wireguard_operations(id,node_id,resource_id,kind,input_digest,input_json,command_proof_id)VALUES($1,$2,$3,'recover_epoch',$4,$5,$1)`, intent.CommandID, testNode, old.ResourceID, sum[:], raw); e != nil {
			return e
		}
		decoded, e := wireguard.DecodePeerCommand(fresh.Command)
		if e != nil {
			return e
		}
		return f.store.recordWGPolicyCommand(f.ctx, tx, decoded, "recover_epoch")
	})
	return e
}
