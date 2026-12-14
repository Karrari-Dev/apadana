package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
)

func projectionPGSample(lifetime string) accounting.Sample {
	return accounting.Sample{Lifetime: lifetime, Sequence: 2, UploadBytes: 10, DownloadBytes: 20}
}

func projectionPGRead(t *testing.T, f *wgServicePGFixture, a users.Account) *WireGuardPolicy {
	t.Helper()
	v, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil || len(v) != 1 {
		t.Fatal("real PG projection unavailable")
	}
	return v[a.ID].PolicyForRevision(a.Revision)
}
func projectionPGFirstFact(t *testing.T, f *wgServicePGFixture, a users.Account, p postgres.WGPlacement) wgpolicy.FirstUseEvidence {
	t.Helper()
	_, sum, e := command.Canonicalize(p.Command)
	if e != nil {
		t.Fatal("synthetic registered policy command invalid")
	}
	var d [32]byte
	copy(d[:], sum)
	s := p.Policy.Spec()
	return wgpolicy.FirstUseEvidence{Version: 1, NodeID: p.NodeID, CommandID: p.Command.ID, UserID: a.ResourceID, ResourceID: p.ResourceID, MeterEpoch: s.MeterEpoch, Lifetime: s.Lifetime, CommandRevision: p.Revision, Generation: p.Generation, PolicyRevision: s.Revision, ObservedUnix: 1794300000, CommandDigest: d, PolicyDigest: p.Policy.Digest(), Sample: projectionPGSample(s.Lifetime)}
}

func TestWGPolicyProjectionPGPersistedExpiryModes(t *testing.T) {
	for _, mode := range []string{"none", "fixed", "duration_days"} {
		t.Run(mode, func(t *testing.T) {
			f := managedPG(t)
			in := managedFiniteInput()
			in.Policy.ExpiryType = mode
			if mode == "fixed" {
				v := time.Unix(1800000000, 123456000).UTC()
				in.Policy.ExpiryAt = &v
			}
			if mode == "duration_days" {
				in.Policy.ExpiryDays = projectionPtr(int64(3))
			}
			a := f.create(t, in).Account
			before := managedFullSnapshot(t, f)
			p := projectionPGRead(t, f, a)
			var deadline int64
			if f.pool.QueryRow(f.ctx, `SELECT deadline_unix FROM wireguard_user_policy_intents WHERE user_id=$1`, a.ResourceID).Scan(&deadline) != nil {
				t.Fatal("committed expiry unavailable")
			}
			if p == nil || p.ExpiryMode != mode || p.FirstObservedAt != nil {
				t.Fatal("unobserved finite policy invented first use")
			}
			if mode == "none" {
				if p.State != "unlimited" || p.EffectiveExpiresAt != nil {
					t.Fatal("unlimited expiry invented deadline")
				}
			} else if p.State != "resolved" || p.EffectiveExpiresAt == nil || p.EffectiveExpiresAt.Unix() != deadline {
				t.Fatal("effective expiry is not actual persisted deadline")
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestWGPolicyProjectionPGFirstUseOnlyAfterCommit(t *testing.T) {
	f := managedPG(t)
	in := managedFiniteInput()
	in.Policy.ExpiryType = "first_connection"
	in.Policy.ExpiryDays = projectionPtr(int64(2))
	a := f.create(t, in).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	fact := projectionPGFirstFact(t, f, a, p)
	managedCounter(t, f, a, fact.Lifetime, fact.Sample.Sequence, fact.Sample.UploadBytes, fact.Sample.DownloadBytes)
	wait := func() {
		t.Helper()
		v := projectionPGRead(t, f, a)
		if v == nil || v.State != "waiting_first_use" || v.FirstObservedAt != nil || v.EffectiveExpiresAt != nil {
			t.Fatal("positive counter or rolled-back event guessed first-use time")
		}
	}
	wait()
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal("fixture tx unavailable")
	}
	defer tx.Rollback(f.ctx)
	if _, e = f.wg.RecordFirstUseBatchTx(f.ctx, tx, fact.NodeID, []wgpolicy.FirstUseEvidence{fact}); e != nil {
		t.Fatal("genuine synthetic evidence rejected")
	}
	if tx.Rollback(f.ctx) != nil {
		t.Fatal("fixture rollback failed")
	}
	wait()
	if e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := f.wg.RecordFirstUseBatchTx(f.ctx, tx, fact.NodeID, []wgpolicy.FirstUseEvidence{fact})
		return e
	}); e != nil {
		t.Fatal("committed first evidence failed")
	}
	before := managedFullSnapshot(t, f)
	v := projectionPGRead(t, f, a)
	if v == nil || v.State != "resolved" || v.FirstObservedAt == nil || v.FirstObservedAt.Unix() != fact.ObservedUnix || v.EffectiveExpiresAt == nil || v.EffectiveExpiresAt.Unix() != fact.ObservedUnix+2*86400 {
		t.Fatal("once-only committed first observation not projected")
	}
	mutationUnchanged(t, f, before)
}

func TestWGPolicyProjectionPGHistoricalEpochAfterResumeOrRekey(t *testing.T) {
	for _, mode := range []string{"resume", "rekey"} {
		t.Run(mode, func(t *testing.T) {
			f := managedPG(t)
			in := managedFiniteInput()
			in.Policy.ExpiryType = "first_connection"
			in.Policy.ExpiryDays = projectionPtr(int64(2))
			a := f.create(t, in).Account
			f.complete(t, wgServicePGNodeOne)
			old := f.peer(t, a, wgServicePGNodeOne)
			fact := projectionPGFirstFact(t, f, a, old)
			managedCounter(t, f, a, fact.Lifetime, fact.Sample.Sequence, fact.Sample.UploadBytes, fact.Sample.DownloadBytes)
			if mode == "resume" {
				a = mutationChange(t, f, a, mutationOperation(880), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
				f.complete(t, wgServicePGNodeOne)
				a = mutationChange(t, f, a, mutationOperation(881), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
				f.complete(t, wgServicePGNodeOne)
			} else {
				if _, e := f.service.Rekey(f.ctx, f.token, mutationOperation(882), a.ID, a.Revision, 1, old.Generation, old.Revision); e != nil {
					t.Fatal("synthetic rekey failed")
				}
				f.complete(t, wgServicePGNodeOne)
				f.complete(t, wgServicePGNodeOne)
			}
			current := f.peer(t, a, wgServicePGNodeOne)
			if current.Generation != old.Generation+1 || current.Policy.Spec().MeterEpoch != fact.MeterEpoch {
				t.Fatal("fixture lost stable historical epoch")
			}
			if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				_, e := f.wg.RecordFirstUseBatchTx(f.ctx, tx, fact.NodeID, []wgpolicy.FirstUseEvidence{fact})
				return e
			}); e != nil {
				t.Fatal("delayed genuine old-generation observation rejected")
			}
			got := projectionPGRead(t, f, a)
			if got == nil || got.FirstObservedAt == nil || got.FirstObservedAt.Unix() != fact.ObservedUnix || got.EffectiveExpiresAt == nil || got.EffectiveExpiresAt.Unix() != fact.ObservedUnix+2*86400 {
				t.Fatal("new generation reset or hid committed historical first use")
			}
		})
	}
}
