package wgservice

import (
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/openvpn"
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func managedPG(t *testing.T) *wgServicePGFixture {
	t.Helper()
	f := wgServicePGSetup(t)
	return f
}
func managedFullSnapshot(t *testing.T, f *wgServicePGFixture) map[string][32]byte {
	t.Helper()
	out := mutationFullSnapshot(t, f)
	extra := mutationPGSnapshot(t, f, []string{"wireguard_user_policy_intents", "wireguard_user_meters", "wireguard_policy_heads", "wireguard_policy_commands"})
	for k, v := range extra {
		out[k] = v
	}
	return out
}
func managedFiniteInput() CreateInput {
	v := wgServicePGInput()
	speed, quota := int64(1200), int64(1000000)
	v.Policy.SpeedKbps = &speed
	v.Policy.VolumeBytes = &quota
	return v
}
func managedCounter(t *testing.T, f *wgServicePGFixture, a users.Account, lifetime string, seq, up, down int64) {
	t.Helper()
	r, e := postgres.NewAccountingStore(f.pool).IngestBatch(f.ctx, wgServicePGNodeOne, []accounting.Sample{{Lifetime: lifetime, Sequence: seq, UploadBytes: up, DownloadBytes: down}})
	if e != nil || len(r) != 1 {
		t.Fatal("synthetic native metric ingest failed", e)
	}
}
func managedAssertPolicy(t *testing.T, p postgres.WGPlacement, speed, quota int64) {
	t.Helper()
	if !p.Policy.Valid() {
		t.Fatal("missing exact managed snapshot")
	}
	v := p.Policy.Spec()
	if v.SpeedKbps == nil || *v.SpeedKbps != speed || v.VolumeBytes == nil || *v.VolumeBytes != quota {
		t.Fatal("published limits do not match desired")
	}
}

func TestManagedPGCreateIssuesOneProfilePerConnection(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	n := int64(2)
	input.Policy.MaxConnections = &n
	input.Policy.ConnectionMode = "strict"
	input.Username = "WGTwoProfiles"
	r, e := f.service.Create(f.ctx, f.token, mutationOperation(881), input)
	if e != nil || r.Replay {
		t.Fatal("two profiles were not created", e)
	}
	var current, lifetimes int
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND is_current),(SELECT count(*) FROM accounting_lifetimes WHERE user_id=$1 AND protocol='wireguard')`, r.Account.ResourceID).Scan(&current, &lifetimes) != nil || current != 2 || lifetimes != 2 {
		t.Fatal("a cap of two did not issue two WireGuard profiles", current, lifetimes)
	}
	deleted, err := f.service.Delete(f.ctx, f.token, mutationOperation(882), r.Account.ID, r.Account.Revision)
	if err != nil || deleted.Replay || !deleted.Account.Deleted {
		t.Fatal("two profiles were not deleted", err)
	}
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND is_current`, r.Account.ResourceID).Scan(&current) != nil || current != 0 {
		t.Fatal("a current profile remained after delete")
	}
}

func TestManagedPGConnectionCountEditChangesProfiles(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	one := int64(1)
	input.Policy.MaxConnections = &one
	input.Policy.ConnectionMode = "strict"
	input.Username = "WGCountEdit"
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	first := f.peer(t, a, wgServicePGNodeOne)
	epoch := first.Policy.Spec().MeterEpoch
	three := int64(3)
	a = mutationChange(t, f, a, mutationOperation(891), ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &three}}}).Account
	var current, lifetimes int
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND is_current),(SELECT count(*) FROM accounting_lifetimes WHERE user_id=$1 AND protocol='wireguard')`, a.ResourceID).Scan(&current, &lifetimes) != nil || current != 3 || lifetimes != 3 {
		t.Fatal("raising the connection count to three did not give three profiles", current, lifetimes)
	}
	var still bool
	if f.pool.QueryRow(f.ctx, `SELECT is_current FROM user_wireguard_bindings WHERE user_resource_id=$1 AND peer_resource_id=$2`, a.ResourceID, first.ResourceID).Scan(&still) != nil || !still {
		t.Fatal("the original profile was replaced")
	}
	kept, err := f.wg.Get(f.ctx, wgServicePGNodeOne, first.ResourceID)
	if err != nil || !kept.Policy.Valid() || kept.Policy.Spec().MeterEpoch != epoch {
		t.Fatal("the kept profile meter changed with the count")
	}
	f.drain(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(892), ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &one}}}).Account
	f.drain(t, wgServicePGNodeOne)
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND is_current`, a.ResourceID).Scan(&current) != nil || current != 1 {
		t.Fatal("lowering the connection count did not keep one profile", current)
	}
	if f.pool.QueryRow(f.ctx, `SELECT is_current FROM user_wireguard_bindings WHERE user_resource_id=$1 AND peer_resource_id=$2`, a.ResourceID, first.ResourceID).Scan(&still) != nil || !still {
		t.Fatal("the original profile was not the one kept")
	}
	a = mutationChange(t, f, a, mutationOperation(893), ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: nil}}}).Account
	if a.Policy.MaxConnections != nil || f.pool.QueryRow(f.ctx, `SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND is_current`, a.ResourceID).Scan(&current) != nil || current != 1 {
		t.Fatal("an empty connection count did not stay one profile")
	}
	nine := int64(9)
	_, e := f.service.Change(f.ctx, f.token, mutationOperation(894), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &nine}}})
	if errors.Is(e, ErrUnsupportedPolicy) || e != nil && !errors.Is(e, ErrExhausted) {
		t.Fatal("a connection count above 8 was rejected", e)
	}
}

func TestManagedPGCreateAndReplayUsesOneExactSnapshot(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	a := f.create(t, input).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	managedAssertPolicy(t, p, 1200, 1000000)
	managedCounter(t, f, a, p.Command.ID, 2, 21, 34)
	before := managedFullSnapshot(t, f)
	r, e := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if e != nil || !r.Replay {
		t.Fatal("exact create retry failed", e)
	}
	mutationUnchanged(t, f, before)
	if f.peer(t, a, wgServicePGNodeOne).Policy.Digest() != p.Policy.Digest() {
		t.Fatal("retry rebuilt changed counter floors")
	}
}
func TestManagedPGPolicyOnlyRetainsIdentityAndLifetime(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	old := f.peer(t, a, wgServicePGNodeOne)
	speed, quota := int64(3000), int64(2000000)
	r := mutationChange(t, f, a, mutationOperation(700), ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}, VolumeBytes: users.Field[*int64]{Present: true, Value: &quota}}})
	p := f.peer(t, r.Account, wgServicePGNodeOne)
	managedAssertPolicy(t, p, speed, quota)
	if p.Generation != old.Generation || p.PublicKey != old.PublicKey || p.AddressIPv4 != old.AddressIPv4 || p.PSKRef != old.PSKRef || p.PrivateRef != old.PrivateRef || p.CredentialRevision != old.CredentialRevision || p.Policy.Spec().Lifetime != old.Command.ID || p.Revision != old.Revision+1 || p.Policy.Spec().Revision != old.Policy.Spec().Revision+1 {
		t.Fatal("policy-only mutation regenerated identity or lifetime")
	}
	f.counts(t, map[string]int{"protocol_secrets": 2, "accounting_lifetimes": 1, "sync_commands": 2})
	before := managedFullSnapshot(t, f)
	replay, e := f.service.Change(f.ctx, f.token, mutationOperation(700), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}, VolumeBytes: users.Field[*int64]{Present: true, Value: &quota}}})
	if e != nil || !replay.Replay {
		t.Fatal("policy operation replay failed", e)
	}
	mutationUnchanged(t, f, before)
}
func TestManagedPGDisabledEditsResumeCurrentLimitsSameKeys(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	days := int64(2)
	input.Policy.ExpiryType = "duration_days"
	input.Policy.ExpiryDays = &days
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	old := f.peer(t, a, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(710), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	f.complete(t, wgServicePGNodeOne)
	speed, quota, three := int64(800), int64(3000000), int64(3)
	a = mutationChange(t, f, a, mutationOperation(711), ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}, VolumeBytes: users.Field[*int64]{Present: true, Value: &quota}, ExpiryDays: users.Field[*int64]{Present: true, Value: &three}}}).Account
	expected := a.UpdatedAt.Unix() + three*86400
	a = mutationChange(t, f, a, mutationOperation(712), ChangeInput{Note: users.Field[*string]{Present: true, Value: nil}}).Account
	f.counts(t, map[string]int{"sync_commands": 2, "protocol_secrets": 2})
	a = mutationChange(t, f, a, mutationOperation(713), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	managedAssertPolicy(t, p, speed, quota)
	if p.PublicKey != old.PublicKey || p.AddressIPv4 != old.AddressIPv4 || p.Generation != old.Generation+1 || p.CredentialRevision != old.CredentialRevision || p.Policy.Spec().MeterEpoch != old.Policy.Spec().MeterEpoch || p.Policy.Spec().DeadlineUnix != expected {
		t.Fatal("resume changed keys/epoch or lost persisted disabled expiry anchor")
	}

	op, ov := placementBindings(old)
	np, nv := placementBindings(p)
	for _, pair := range [][2]secretbox.Binding{{op, np}, {ov, nv}} {
		e1, e := f.secrets.Get(f.ctx, pair[0])
		if e != nil {
			t.Fatal("old encrypted fixture unavailable")
		}
		e2, e := f.secrets.Get(f.ctx, pair[1])
		if e != nil {
			t.Fatal("resumed encrypted fixture unavailable")
		}
		k1, e := f.box.Open(pair[0], e1)
		if e != nil {
			t.Fatal("old fixture decrypt failed")
		}
		k2, e := f.box.Open(pair[1], e2)
		same := k1 == k2
		clear(k1[:])
		clear(k2[:])
		if e != nil || !same {
			t.Fatal("resume generated different client material")
		}
	}
	f.complete(t, wgServicePGNodeOne)
}

func TestManagedPGInactiveCreateEditsThenEnable(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	input.Active = false
	a := f.create(t, input).Account
	f.counts(t, map[string]int{"sync_commands": 0, "protocol_secrets": 0})
	quota := int64(3333333)
	a = mutationChange(t, f, a, mutationOperation(720), ChangeInput{Policy: users.PolicyChange{VolumeBytes: users.Field[*int64]{Present: true, Value: &quota}}}).Account
	a = mutationChange(t, f, a, mutationOperation(721), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	managedAssertPolicy(t, p, 1200, quota)
}
func TestManagedPGInFlightPolicyCapAndLocationEditsAreAccepted(t *testing.T) {
	for _, kind := range []string{"pending", "device-cap", "other-node"} {
		t.Run(kind, func(t *testing.T) {
			f := managedPG(t)
			a := f.create(t, managedFiniteInput()).Account
			before := managedFullSnapshot(t, f)
			speed, n := int64(700), int64(2)
			switch kind {
			case "pending":
				old := f.peer(t, a, wgServicePGNodeOne)
				r, e := f.service.Change(f.ctx, f.token, mutationOperation(730), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}}})
				if e != nil {
					t.Fatal("edit while the previous apply is in flight was refused", e)
				}
				later := int64(900)
				r, e = f.service.Change(f.ctx, f.token, mutationOperation(733), a.ID, r.Account.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &later}}})
				if e != nil {
					t.Fatal("second back-to-back edit was refused", e)
				}
				p := f.peer(t, r.Account, wgServicePGNodeOne)
				if p.State != "pending" || p.Revision != old.Revision+2 || p.Generation != old.Generation || p.PublicKey != old.PublicKey || p.Policy.Spec().SpeedKbps == nil || *p.Policy.Spec().SpeedKbps != later {
					t.Fatal("latest edit is not the pending desired state", p.State, p.Revision, old.Revision)
				}
				f.complete(t, wgServicePGNodeOne)
				p = f.peer(t, r.Account, wgServicePGNodeOne)
				if p.State != "active" || p.Policy.Spec().SpeedKbps == nil || *p.Policy.Spec().SpeedKbps != later {
					t.Fatal("latest edit was not applied", p.State)
				}
				return
			case "device-cap":
				old := f.peer(t, a, wgServicePGNodeOne)
				r, e := f.service.Change(f.ctx, f.token, mutationOperation(731), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &n}}})
				if e != nil || r.Account.Policy.MaxConnections == nil || *r.Account.Policy.MaxConnections != n {
					t.Fatal("a connection cap edit while the profile is in flight was refused", e)
				}
				p := f.peer(t, r.Account, wgServicePGNodeOne)
				if p.PublicKey != old.PublicKey || p.Generation != old.Generation {
					t.Fatal("a connection cap edit replaced the current profile")
				}
				return
			case "other-node":
				old := f.peer(t, a, wgServicePGNodeOne)
				r, e := f.service.Change(f.ctx, f.token, mutationOperation(732), a.ID, a.Revision, ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{1, 2}}})
				if e != nil {
					t.Fatal("adding a secondary location was refused", e)
				}
				p := f.peer(t, r.Account, wgServicePGNodeOne)
				if p.PublicKey != old.PublicKey || p.Generation != old.Generation {
					t.Fatal("adding a secondary location replaced the main profile")
				}
				return
			}
			mutationUnchanged(t, f, before)
		})
	}
}
func TestManagedPGRekeyUsesExplicitPolicyAndHistoricalReplay(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	old := f.peer(t, a, wgServicePGNodeOne)
	r, e := f.service.Rekey(f.ctx, f.token, mutationOperation(740), a.ID, a.Revision, 1, old.Generation, old.Revision)
	if e != nil {
		t.Fatal("managed rekey prepare failed", e)
	}
	f.complete(t, wgServicePGNodeOne)
	p := f.peer(t, r.Account, wgServicePGNodeOne)
	managedAssertPolicy(t, p, 1200, 1000000)
	if p.PublicKey == old.PublicKey || p.AddressIPv4 != old.AddressIPv4 || p.Generation != 2 || p.Policy.Spec().MeterEpoch != old.Policy.Spec().MeterEpoch {
		t.Fatal("managed rekey identity or meter invalid")
	}
	f.complete(t, wgServicePGNodeOne)
	before := managedFullSnapshot(t, f)
	r, e = f.service.Rekey(f.ctx, f.token, mutationOperation(740), a.ID, a.Revision, 1, old.Generation, old.Revision)
	if e != nil || !r.Replay {
		t.Fatal("old managed rekey history invalidated", e)
	}
	mutationUnchanged(t, f, before)
}

func TestManagedPGProjectionKnownZeroRealBytesAndUnknown(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	projection, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil {
		t.Fatal("batch projection failed", e)
	}
	v := projection[a.ID]
	if v.Usage.State != "accounted" || v.Usage.UploadBytes == nil || *v.Usage.UploadBytes != 0 || v.Usage.AccountedAt == nil || len(v.Sync) != 1 || v.Sync[0].State != "pending" || v.Sync[0].AcknowledgedAt != nil {
		t.Fatal("registered zero or pending ACK was fabricated")
	}
	f.complete(t, wgServicePGNodeOne)
	managedCounter(t, f, a, p.Command.ID, 2, 1024, 2048)
	projection, e = f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil {
		t.Fatal("real metric projection failed", e)
	}
	v = projection[a.ID]
	if *v.Usage.UploadBytes != 1024 || *v.Usage.DownloadBytes != 2048 || v.Sync[0].State != "configured" || v.Sync[0].AcknowledgedAt == nil {
		t.Fatal("actual cumulative metric/ACK absent")
	}
	if _, e = f.pool.Exec(f.ctx, `UPDATE accounting_protocol_totals SET download_bytes=download_bytes+1 WHERE user_id=$1 AND protocol='wireguard'`, a.ResourceID); e != nil {
		t.Fatal("synthetic inconsistency fixture failed")
	}
	projection, e = f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil || projection[a.ID].Usage.State != "unknown" || projection[a.ID].Usage.UploadBytes != nil {
		t.Fatal("inconsistent counter became fabricated zero")
	}
}
func TestManagedPGProjectionResetShowsOpenPeriod(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	f.complete(t, wgServicePGNodeOne)
	managedCounter(t, f, a, p.Command.ID, 2, 1024, 2048)
	if e := postgres.NewAccountingStore(f.pool).OpenBillingPeriod(f.ctx, a.ResourceID, mutationOperation(901), nil); e != nil {
		t.Fatal("usage reset period failed", e)
	}
	projection, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil {
		t.Fatal("period projection failed", e)
	}
	v := projection[a.ID]
	if v.Usage.State != "accounted" || v.Usage.UploadBytes == nil || *v.Usage.UploadBytes != 0 || *v.Usage.DownloadBytes != 0 {
		t.Fatal("reset still shows all-time usage")
	}
	managedCounter(t, f, a, p.Command.ID, 3, 1100, 2200)
	projection, e = f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil {
		t.Fatal("later period projection failed", e)
	}
	v = projection[a.ID]
	if v.Usage.State != "accounted" || v.Usage.UploadBytes == nil || *v.Usage.UploadBytes != 76 || *v.Usage.DownloadBytes != 152 {
		t.Fatal("usage since reset was not shown")
	}
}

func TestManagedPGProjectionMissingInactiveNeverZero(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	input.Active = false
	a := f.create(t, input).Account
	p, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID})
	if e != nil || p[a.ID].Usage.State != "unknown" || p[a.ID].Usage.UploadBytes != nil || len(p[a.ID].Sync) != 0 {
		t.Fatal("unregistered inactive account invented usage/peer")
	}
}

func TestManagedPGDesiredExpiryConstraintAndRollback(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	day := int64(2)
	input.Policy.ExpiryType = "duration_days"
	input.Policy.ExpiryDays = &day
	a := f.create(t, input).Account
	before := managedFullSnapshot(t, f)
	_, e := f.pool.Exec(f.ctx, `UPDATE wireguard_user_policy_intents SET duration_anchor=duration_anchor+interval '1 day',deadline_unix=deadline_unix+86400 WHERE user_id=$1`, a.ResourceID)
	if e == nil {
		t.Fatal("metadata-only SQL extended expiry")
	}
	mutationUnchanged(t, f, before)
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal("fixture transaction unavailable")
	}
	defer tx.Rollback(f.ctx)
	_, e = tx.Exec(f.ctx, `UPDATE user_accounts SET revision=revision+1,updated_at=clock_timestamp() WHERE id=$1`, a.ID)
	if e != nil {
		t.Fatal("provisional fixture write failed")
	}
	if e = tx.Commit(f.ctx); e == nil {
		t.Fatal("account revision committed without desired metadata CAS")
	}
	mutationUnchanged(t, f, before)
}

func TestManagedPGProjectionAuthAndStorageFailures(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	if _, e := f.service.ProjectUsers(f.ctx, [32]byte{9}, []int64{a.ID}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown actor read usage")
	}
	if _, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID, a.ID}); !errors.Is(e, ErrInvalid) {
		t.Fatal("duplicate IDs allowed")
	}
	if _, e := f.service.ProjectUsers(f.ctx, f.token, []int64{999999}); !errors.Is(e, ErrNotFound) {
		t.Fatal("missing user projected zero")
	}

	f.pool.Close()
	if _, e := f.service.ProjectUsers(f.ctx, f.token, []int64{a.ID}); !errors.Is(e, ErrStorage) {
		t.Fatal("closed pool error was not sanitized")
	}
}

func TestManagedPGFirstConnectionDoesNotGuessTime(t *testing.T) {
	f := managedPG(t)
	input := managedFiniteInput()
	days := int64(3)
	input.Policy.ExpiryType = "first_connection"
	input.Policy.ExpiryDays = &days
	a := f.create(t, input).Account
	p := f.peer(t, a, wgServicePGNodeOne)
	if p.Policy.Spec().FirstObservedUnix != 0 || p.Policy.Spec().DeadlineUnix != 0 {
		t.Fatal("creation guessed first connection time")
	}
}

func TestManagedPGConcurrentPolicyCAS(t *testing.T) {
	for _, exact := range []bool{true, false} {
		name := "different-operation"
		if exact {
			name = "exact-replay"
		}
		t.Run(name, func(t *testing.T) {
			f := managedPG(t)
			a := f.create(t, managedFiniteInput()).Account
			f.complete(t, wgServicePGNodeOne)
			speed := int64(4321)
			input := ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}}}
			type outcome struct {
				r MutationResult
				e error
			}
			ch := make(chan outcome, 2)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < 2; i++ {
				op := mutationOperation(760)
				if !exact {
					op = mutationOperation(760 + i)
				}
				wg.Go(func() {
					<-start
					r, e := f.service.Change(f.ctx, f.token, op, a.ID, a.Revision, input)
					ch <- outcome{r, e}
				})
			}
			close(start)
			wg.Wait()
			close(ch)
			accepted, replayed, conflict := 0, 0, 0
			for v := range ch {
				if v.e == nil {
					accepted++
					if v.r.Replay {
						replayed++
					}
				} else if errors.Is(v.e, ErrConflict) {
					conflict++
				} else {
					t.Fatal("unexpected concurrent policy result", v.e)
				}
			}
			if exact && (accepted != 2 || replayed != 1) || !exact && (accepted != 2 || replayed != 0 || conflict != 0) {
				t.Fatal("concurrent edits were not both applied in order", accepted, replayed, conflict)
			}
			current, e := f.service.users.Get(f.ctx, a.ID)
			if e != nil || current.Policy.SpeedKbps == nil || *current.Policy.SpeedKbps != speed {
				t.Fatal("latest edit is not the stored state", e)
			}
			p := f.peer(t, current, wgServicePGNodeOne)
			if p.Policy.Spec().SpeedKbps == nil || *p.Policy.Spec().SpeedKbps != speed {
				t.Fatal("latest edit is not the WireGuard desired state")
			}
			f.counts(t, map[string]int{"accounting_lifetimes": 1, "protocol_secrets": 2})
		})
	}
}

func managedOpenVPNKey(f *wgServicePGFixture) [32]byte {
	var key [32]byte
	for i := range key {
		key[i] = 9
	}
	f.service.openVPNKeyID = wgServicePGKeyID
	f.service.openVPNKey = key
	return key
}

func TestManagedPGOpenVPNSwitchStoresTheFlagWithoutAnAccount(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Policy.OpenVPNEnabled = true
	a := f.create(t, input).Account
	if !a.Policy.OpenVPNEnabled || !a.Policy.WireGuardEnabled {
		t.Fatal("the OpenVPN switch was not stored")
	}
	f.complete(t, wgServicePGNodeOne)
	peer := f.peer(t, a, wgServicePGNodeOne)
	var commands, secrets, foreign int
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sync_commands),(SELECT count(*) FROM protocol_secrets),(SELECT count(*) FROM protocol_secrets WHERE kind <> 'wireguard.psk.v1' AND kind <> 'wireguard.client-private.v1')`).Scan(&commands, &secrets, &foreign) != nil || commands != 1 || secrets != 2 || foreign != 0 {
		t.Fatal("the OpenVPN switch stored an account secret")
	}
	a = mutationChange(t, f, a, mutationOperation(940), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: false}}}).Account
	if a.Policy.OpenVPNEnabled {
		t.Fatal("the OpenVPN switch stayed on")
	}
	a = mutationChange(t, f, a, mutationOperation(941), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	if !a.Policy.OpenVPNEnabled {
		t.Fatal("the OpenVPN switch did not turn on")
	}
	again := f.peer(t, a, wgServicePGNodeOne)
	if again.ResourceID != peer.ResourceID || again.Generation != peer.Generation || again.Revision != peer.Revision || again.PublicKey != peer.PublicKey || again.AddressIPv4 != peer.AddressIPv4 {
		t.Fatal("the OpenVPN switch changed the WireGuard peer")
	}
	f.counts(t, map[string]int{"sync_commands": 1, "protocol_secrets": 2, "openvpn_accounts": 1, "openvpn_authorities": 1, "openvpn_servers": 1})
	changed := mutationChange(t, f, a, mutationOperation(942), ChangeInput{Policy: users.PolicyChange{AnyConnectEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	if !changed.Policy.AnyConnectEnabled || !changed.Policy.OpenVPNEnabled {
		t.Fatal("the AnyConnect switch was not stored")
	}
	kept := f.peer(t, changed, wgServicePGNodeOne)
	if kept.ResourceID != peer.ResourceID || kept.Generation != peer.Generation || kept.Revision != peer.Revision || kept.PublicKey != peer.PublicKey || kept.AddressIPv4 != peer.AddressIPv4 {
		t.Fatal("the AnyConnect switch changed the WireGuard peer")
	}
	var accounts, nonceLen, secretLen int
	var passwordID string
	if f.pool.QueryRow(f.ctx, `SELECT count(*), coalesce(max(octet_length(password_nonce)),0), coalesce(max(octet_length(password_ciphertext)),0), coalesce(max(password_id::text),'') FROM ocserv_accounts WHERE user_resource_id=$1`, changed.ResourceID).Scan(&accounts, &nonceLen, &secretLen, &passwordID) != nil || accounts != 1 || nonceLen != 12 || secretLen != 36 || passwordID == "" {
		t.Fatal("the AnyConnect switch did not store one sealed password")
	}
	off := mutationChange(t, f, changed, mutationOperation(943), ChangeInput{Policy: users.PolicyChange{AnyConnectEnabled: users.Field[bool]{Present: true, Value: false}}}).Account
	on := mutationChange(t, f, off, mutationOperation(944), ChangeInput{Policy: users.PolicyChange{AnyConnectEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	var keptID string
	if !on.Policy.AnyConnectEnabled || f.pool.QueryRow(f.ctx, `SELECT password_id::text FROM ocserv_accounts WHERE user_resource_id=$1`, on.ResourceID).Scan(&keptID) != nil || keptID != passwordID {
		t.Fatal("the AnyConnect switch replaced the sealed password")
	}
	withL2TP := mutationChange(t, f, on, mutationOperation(945), ChangeInput{Policy: users.PolicyChange{L2TPEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	if !withL2TP.Policy.L2TPEnabled || !withL2TP.Policy.AnyConnectEnabled {
		t.Fatal("the L2TP switch was not stored")
	}
	keptL2TP := f.peer(t, withL2TP, wgServicePGNodeOne)
	if keptL2TP.ResourceID != peer.ResourceID || keptL2TP.Generation != peer.Generation || keptL2TP.Revision != peer.Revision || keptL2TP.PublicKey != peer.PublicKey || keptL2TP.AddressIPv4 != peer.AddressIPv4 {
		t.Fatal("the L2TP switch changed the WireGuard peer")
	}
	var l2tpAccounts, l2tpNonce, l2tpSecret int
	var l2tpPasswordID string
	if f.pool.QueryRow(f.ctx, `SELECT count(*), coalesce(max(octet_length(password_nonce)),0), coalesce(max(octet_length(password_ciphertext)),0), coalesce(max(password_id::text),'') FROM l2tp_accounts WHERE user_resource_id=$1`, withL2TP.ResourceID).Scan(&l2tpAccounts, &l2tpNonce, &l2tpSecret, &l2tpPasswordID) != nil || l2tpAccounts != 1 || l2tpNonce != 12 || l2tpSecret != 36 || l2tpPasswordID == "" {
		t.Fatal("the L2TP switch did not store one sealed password")
	}
	l2tpOff := mutationChange(t, f, withL2TP, mutationOperation(946), ChangeInput{Policy: users.PolicyChange{L2TPEnabled: users.Field[bool]{Present: true, Value: false}}}).Account
	l2tpOn := mutationChange(t, f, l2tpOff, mutationOperation(947), ChangeInput{Policy: users.PolicyChange{L2TPEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	var keptL2TPID string
	if !l2tpOn.Policy.L2TPEnabled || f.pool.QueryRow(f.ctx, `SELECT password_id::text FROM l2tp_accounts WHERE user_resource_id=$1`, l2tpOn.ResourceID).Scan(&keptL2TPID) != nil || keptL2TPID != l2tpPasswordID {
		t.Fatal("the L2TP switch replaced the sealed password")
	}
}

func TestManagedPGOpenVPNSwitchIssuesOneAccount(t *testing.T) {
	f := managedPG(t)
	plain := f.newService(t)
	blocked := managedFiniteInput()
	blocked.Username = "WGNoOpenVPNKey"
	blocked.Policy.OpenVPNEnabled = true
	if _, err := plain.Create(f.ctx, f.token, mutationOperation(959), blocked); !errors.Is(err, ErrStorage) {
		t.Fatal("the switch issued an account without a key")
	}
	key := managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Username = "WGOpenVPN"
	input.Policy.OpenVPNEnabled = true
	first := f.create(t, input).Account
	secondInput := input
	secondInput.Username = "WGOpenVPNTwo"
	secondResult, err := f.service.Create(f.ctx, f.token, mutationOperation(960), secondInput)
	if err != nil {
		t.Fatal("the second OpenVPN account was not issued")
	}
	second := secondResult.Account
	f.counts(t, map[string]int{"openvpn_accounts": 2, "openvpn_authorities": 1, "openvpn_servers": 1, "protocol_secrets": 4})
	firstID := openVPNAccountID(t, f, first, key)
	secondID := openVPNAccountID(t, f, second, key)
	if firstID == "" || secondID == "" || firstID == secondID {
		t.Fatal("the two accounts were not distinct")
	}
	replay, err := f.service.Create(f.ctx, f.token, wgServicePGOperation, input)
	if err != nil || !replay.Replay {
		t.Fatal("create replay issued another account")
	}
	if openVPNAccountID(t, f, first, key) != firstID {
		t.Fatal("create replay replaced the account")
	}
	toggled := mutationChange(t, f, first, mutationOperation(961), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: false}}}).Account
	toggled = mutationChange(t, f, toggled, mutationOperation(962), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	if !toggled.Policy.OpenVPNEnabled || openVPNAccountID(t, f, first, key) != firstID {
		t.Fatal("the switch replaced the account")
	}
	f.complete(t, wgServicePGNodeOne)
	f.complete(t, wgServicePGNodeOne)
	deleted, err := f.service.Delete(f.ctx, f.token, mutationOperation(963), second.ID, second.Revision)
	if err != nil || !deleted.Account.Deleted {
		t.Fatal("delete did not finish the OpenVPN account")
	}
	f.complete(t, wgServicePGNodeOne)
	if err = f.service.EraseReady(f.ctx); err != nil {
		t.Fatal("erasure failed")
	}
	if err = f.service.ConfirmLocalRevocations(f.ctx, []int64{second.ID}); err != nil {
		t.Fatal(err)
	}
	if err = f.service.EraseReady(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Get(f.ctx, f.token, second.ID); !errors.Is(err, ErrNotFound) {
		var state string
		_ = f.pool.QueryRow(f.ctx, `SELECT COALESCE(string_agg(state, ','), '') FROM wireguard_placements`).Scan(&state)
		t.Fatalf("the deleted account remained, placements %s", state)
	}
	var left, kept, authorities, servers int
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM openvpn_accounts WHERE user_resource_id=$1),(SELECT count(*) FROM openvpn_accounts WHERE user_resource_id=$2),(SELECT count(*) FROM openvpn_authorities),(SELECT count(*) FROM openvpn_servers)`, second.ResourceID, first.ResourceID).Scan(&left, &kept, &authorities, &servers) != nil || left != 0 || kept != 1 || authorities != 1 || servers != 1 {
		t.Fatal("erasure removed the wrong OpenVPN account")
	}
}

func openVPNAccountID(t *testing.T, f *wgServicePGFixture, user users.Account, key [32]byte) string {
	t.Helper()
	var certificateID, passwordID, node, keyID string
	var generation, credentialRevision, certificateVersion, passwordVersion int64
	var certificateNonce, certificateBody, passwordNonce, passwordBody []byte
	err := f.pool.QueryRow(f.ctx, `SELECT node_id::text,generation,credential_revision,certificate_id::text,certificate_version,password_id::text,password_version,key_id::text,certificate_nonce,certificate_ciphertext,password_nonce,password_ciphertext FROM openvpn_accounts WHERE user_resource_id=$1`, user.ResourceID).Scan(&node, &generation, &credentialRevision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &keyID, &certificateNonce, &certificateBody, &passwordNonce, &passwordBody)
	if err != nil || len(certificateNonce) != 12 || len(passwordNonce) != 12 {
		t.Fatal("the OpenVPN account was not stored")
	}
	material := openvpn.Material{KeyID: keyID, NodeID: node, ResourceID: user.ResourceID, Generation: generation, CredentialRevision: credentialRevision, CertificateID: certificateID, PasswordID: passwordID, CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: time.Unix(1_700_000_000, 0).UTC()}
	var certificateNonceFixed, passwordNonceFixed [12]byte
	copy(certificateNonceFixed[:], certificateNonce)
	copy(passwordNonceFixed[:], passwordNonce)
	certificate, err := openvpn.OpenCertificate(key, material, openvpn.Sealed{Version: 1, KeyID: keyID, Nonce: certificateNonceFixed, Ciphertext: certificateBody})
	password, passwordErr := openvpn.OpenPassword(key, material, openvpn.Sealed{Version: 1, KeyID: keyID, Nonce: passwordNonceFixed, Ciphertext: passwordBody})
	defer clear(password)
	defer clear(certificateBody)
	defer clear(passwordBody)
	if err != nil || passwordErr != nil || certificate.Client == nil || certificate.Client.Subject.CommonName != user.ResourceID || len(password) != 20 {
		t.Fatal("the OpenVPN account did not open")
	}
	return certificateID
}

func TestManagedPGOpenVPNAccountPreparesAdmission(t *testing.T) {
	f := managedPG(t)
	key := managedOpenVPNKey(f)
	blocked := t.TempDir()
	live := openvpn.Settings{Address: "127.0.0.1", Port: 41194, Device: "ovtnad0", Network: "10.77.33.0", Mask: "255.255.255.0"}
	if f.service.prepareOpenVPNDirectory(f.ctx, wgServicePGKeyID, filepath.Join(blocked, "installed"), live) == nil {
		t.Fatal("the installed listener was accepted")
	}
	if f.service.prepareOpenVPNDirectory(f.ctx, wgServicePGKeyID, "/var/lib/apadana/openvpn", openvpn.Settings{Address: "127.0.0.1", Port: 41195, Device: "ovtnad0", Network: "10.77.33.0", Mask: "255.255.255.0"}) == nil {
		t.Fatal("the installed directory was accepted")
	}
	input := managedFiniteInput()
	input.Username = "WGOpenVPNAdmit"
	input.Policy.OpenVPNEnabled = true
	account := f.create(t, input).Account
	var servers int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM openvpn_servers`).Scan(&servers) != nil || servers != 1 {
		t.Fatal("the authority has no server")
	}
	root := os.Getenv("APADANA_OPENVPN_ADMIT_DIR")
	if root == "" {
		root = t.TempDir()
	} else if filepath.Base(root) != "apadana-ovpn-admit" || strings.Contains(root, "apadana"+string(filepath.Separator)+"openvpn") {
		t.Fatal("admit directory was not private")
	} else if os.RemoveAll(root) != nil || os.MkdirAll(root, 0700) != nil {
		t.Fatal("admit directory was not prepared")
	}
	port := admitPort(t)
	settings := openvpn.Settings{Address: "127.0.0.1", Port: port, Device: "ovtnad0", Network: "10.77.33.0", Mask: "255.255.255.0"}
	serverDir := filepath.Join(root, "server")
	if f.service.prepareOpenVPNDirectory(f.ctx, account.ResourceID, serverDir, settings) != nil {
		t.Fatal("the account was not prepared")
	}
	if f.service.prepareOpenVPNDirectory(f.ctx, account.ResourceID, serverDir, settings) == nil {
		t.Fatal("an existing service directory was replaced")
	}
	info, err := os.Stat(filepath.Join(serverDir, "passwords"))
	if err != nil || info.Size() == 0 || info.Mode().Perm() != 0600 {
		t.Fatal("the private service file was not written")
	}
	clientDir := filepath.Join(root, "client")
	if os.MkdirAll(clientDir, 0700) != nil {
		t.Fatal("fixture")
	}
	profile, secret := issuedProfile(t, f, account, key, port)
	defer clear(profile)
	defer clear(secret)
	if writeAdmitFile(filepath.Join(clientDir, "profile.ovpn"), profile) != nil || writeAdmitFile(filepath.Join(clientDir, "auth.txt"), secret) != nil || writeAdmitFile(filepath.Join(clientDir, "auth-wrong.txt"), []byte(account.ResourceID+"\nxxxxxxxxxxxxxxxxxxxx\n")) != nil {
		t.Fatal("the client file was not saved")
	}
	meta := "name=" + account.ResourceID + "\nserverDev=ovtnad0\nclientDev=ovtnad1\npool=10.77.33.0/24\n"
	if writeAdmitFile(filepath.Join(root, "meta"), []byte(meta)) != nil {
		t.Fatal("fixture")
	}
}

func admitPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("fixture")
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	if port == 41194 || port == 51820 {
		return admitPort(t)
	}
	return port
}

func issuedProfile(t *testing.T, f *wgServicePGFixture, user users.Account, key [32]byte, port int) ([]byte, []byte) {
	t.Helper()
	var certificateID, passwordID, node, keyID string
	var generation, credentialRevision, certificateVersion, passwordVersion int64
	var certificateNonce, certificateBody, passwordNonce, passwordBody []byte
	err := f.pool.QueryRow(f.ctx, `SELECT node_id::text,generation,credential_revision,certificate_id::text,certificate_version,password_id::text,password_version,key_id::text,certificate_nonce,certificate_ciphertext,password_nonce,password_ciphertext FROM openvpn_accounts WHERE user_resource_id=$1`, user.ResourceID).Scan(&node, &generation, &credentialRevision, &certificateID, &certificateVersion, &passwordID, &passwordVersion, &keyID, &certificateNonce, &certificateBody, &passwordNonce, &passwordBody)
	if err != nil {
		t.Fatal("the OpenVPN account was not stored")
	}
	defer clear(certificateBody)
	defer clear(passwordBody)
	material := openvpn.Material{KeyID: keyID, NodeID: node, ResourceID: user.ResourceID, Generation: generation, CredentialRevision: credentialRevision, CertificateID: certificateID, PasswordID: passwordID, CertificateVersion: certificateVersion, PasswordVersion: passwordVersion, Now: time.Unix(1_700_000_000, 0).UTC()}
	var certificateNonceFixed, passwordNonceFixed [12]byte
	copy(certificateNonceFixed[:], certificateNonce)
	copy(passwordNonceFixed[:], passwordNonce)
	profile, err := openvpn.ClientFile(key, material, openvpn.Sealed{Version: 1, KeyID: keyID, Nonce: certificateNonceFixed, Ciphertext: certificateBody}, openvpn.Sealed{Version: 1, KeyID: keyID, Nonce: passwordNonceFixed, Ciphertext: passwordBody}, "127.0.0.1", port)
	if err != nil {
		t.Fatal("the client file was not rendered")
	}
	config, secret := profile.Config(), profile.Password()
	if bytesContain(config, secret) {
		clear(config)
		clear(secret)
		t.Fatal("the client file repeated its secret")
	}
	return config, secret
}

func bytesContain(config, secret []byte) bool {
	if len(secret) < 3 {
		return true
	}
	body := secret
	if i := indexByte(secret, '\n'); i >= 0 && i+1 < len(secret) {
		body = secret[i+1:]
		if j := indexByte(body, '\n'); j >= 0 {
			body = body[:j]
		}
	}
	return len(body) == 0 || bytesHas(config, body)
}

func indexByte(body []byte, needle byte) int {
	for i, b := range body {
		if b == needle {
			return i
		}
	}
	return -1
}

func bytesHas(body, needle []byte) bool {
	if len(needle) == 0 || len(needle) > len(body) {
		return false
	}
	for i := 0; i+len(needle) <= len(body); i++ {
		match := true
		for j := range needle {
			if body[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestManagedPGOpenVPNServiceTrustOmitsADisabledAccount(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Username = "WGTrustPush"
	input.Policy.OpenVPNEnabled = true
	first := f.create(t, input).Account
	secondInput := input
	secondInput.Username = "WGTrustOff"
	secondResult, err := f.service.Create(f.ctx, f.token, mutationOperation(974), secondInput)
	if err != nil {
		t.Fatal("the second account was not issued")
	}
	second := secondResult.Account
	leaf, logins, ok, err := f.service.OpenVPNServiceTrust(f.ctx, wgServicePGNodeOne)
	if err != nil || !ok || len(logins) != 2 || leaf.CA == nil || leaf.Cert == nil || leaf.Key == nil {
		ClearOpenVPNLogins(logins)
		t.Fatal("the service trust was not opened")
	}
	defer ClearOpenVPNLogins(logins)
	names := map[string]bool{}
	for _, login := range logins {
		if len(login.Password) != 20 || strings.Contains(login.String(), string(login.Password)) || strings.Contains(leaf.String(), string(login.Password)) {
			t.Fatal("a password was exposed")
		}
		names[login.Name] = true
	}
	if !names[first.ResourceID] || !names[second.ResourceID] {
		t.Fatal("an admitted account was missing")
	}
	ca := append([]byte(nil), leaf.CA.Raw...)
	disabled := mutationChange(t, f, second, mutationOperation(975), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: false}}}).Account
	if disabled.Policy.OpenVPNEnabled {
		t.Fatal("the switch stayed on")
	}
	again, left, ok, err := f.service.OpenVPNServiceTrust(f.ctx, wgServicePGNodeOne)
	if err != nil || !ok || len(left) != 1 || left[0].Name != first.ResourceID || !bytes.Equal(again.CA.Raw, ca) {
		ClearOpenVPNLogins(left)
		t.Fatal("a disabled account stayed in the service")
	}
	ClearOpenVPNLogins(left)
	if _, _, ok, err = f.service.OpenVPNServiceTrust(f.ctx, "22222222-2222-4222-8222-222222222222"); err != nil || ok {
		t.Fatal("another node invented a certificate")
	}
}

func writeAdmitFile(path string, body []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func TestManagedPGStaleRevisionEditAppliesOnLatest(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	first, second := int64(3000), int64(5000)
	r1, e := f.service.Change(f.ctx, f.token, mutationOperation(780), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &first}}})
	if e != nil {
		t.Fatal(e)
	}
	r2, e := f.service.Change(f.ctx, f.token, mutationOperation(781), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &second}}})
	if e != nil || r2.Account.Revision <= r1.Account.Revision || r2.Account.Policy.SpeedKbps == nil || *r2.Account.Policy.SpeedKbps != second {
		t.Fatal("an edit sent with the previous revision was not applied on top of the latest", e)
	}
	again, e := f.service.Change(f.ctx, f.token, mutationOperation(781), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &second}}})
	if e != nil || !again.Replay || again.Account.Revision != r2.Account.Revision {
		t.Fatal("retrying the same edit was not a replay", e)
	}
	if _, e = f.service.Change(f.ctx, f.token, mutationOperation(782), a.ID, r2.Account.Revision+5, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &first}}}); !errors.Is(e, ErrConflict) {
		t.Fatal("a revision from the future was accepted", e)
	}
	f.complete(t, wgServicePGNodeOne)
	p := f.peer(t, r2.Account, wgServicePGNodeOne)
	if p.State != "active" || p.Policy.Spec().SpeedKbps == nil || *p.Policy.Spec().SpeedKbps != second {
		t.Fatal("latest edit was not applied to WireGuard", p.State)
	}
}

func TestManagedPGSpeedEditsWhileNodeOfflineReachTheNodeOnReturn(t *testing.T) {
	f := managedPG(t)
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	a := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	speed := func(v int64) ChangeInput {
		return ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &v}}}
	}
	off := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	on := ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}
	r, e := f.service.Change(f.ctx, f.token, mutationOperation(790), a.ID, a.Revision, speed(6000))
	if e != nil || f.peer(t, r.Account, wgServicePGNodeOne).State != "pending" {
		t.Fatal("speed edit did not start", e)
	}
	for i, in := range []ChangeInput{off, speed(4000), on, off, on, speed(7000)} {
		if r, e = f.service.Change(f.ctx, f.token, mutationOperation(791+i), a.ID, r.Account.Revision, in); e != nil {
			t.Fatal("edit while the node is away was refused", i, e)
		}
	}
	if err := convergeNow(t, f.pool, f.service); err != nil {
		t.Fatal(err)
	}
	f.complete(t, wgServicePGNodeOne)
	if err := convergeNow(t, f.pool, f.service); err != nil {
		t.Fatal(err)
	}
	var left bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_converge WHERE user_id=$1)`, a.ID).Scan(&left); err != nil || left {
		t.Fatal("deferred change left behind", err)
	}
	if p := f.peer(t, r.Account, wgServicePGNodeOne); p.State == "pending" {
		f.complete(t, wgServicePGNodeOne)
	}
	p := f.peer(t, r.Account, wgServicePGNodeOne)
	if p.State != "active" || p.Policy.Spec().SpeedKbps == nil || *p.Policy.Spec().SpeedKbps != 7000 {
		t.Fatal("the latest stored speed did not reach WireGuard", p.State)
	}
}

func TestManagedPGPasswordOnlyChangeReplacesOnlyThoseCredentials(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Policy.OpenVPNEnabled = true
	input.Policy.AnyConnectEnabled = true
	input.Policy.L2TPEnabled = true
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	sealed := func(table string) string {
		t.Helper()
		var raw string
		if err := f.pool.QueryRow(f.ctx, `SELECT encode(password_nonce,'hex')||encode(password_ciphertext,'hex') FROM `+table+` WHERE user_resource_id=$1`, a.ResourceID).Scan(&raw); err != nil {
			t.Fatal("cannot read the sealed password", table, err)
		}
		return raw
	}
	tables := []string{"openvpn_accounts", "ocserv_accounts", "l2tp_accounts"}
	before := map[string]string{}
	for _, table := range tables {
		before[table] = sealed(table)
	}
	all := ChangeInput{OpenVPNPassword: []byte("ovpn-new-1"), AnyConnectPassword: []byte("ac-new-1"), L2TPPassword: []byte("l2tp-new-1")}
	changed := mutationChange(t, f, a, mutationOperation(960), all).Account
	if changed.Revision != a.Revision+1 || !reflect.DeepEqual(changed.Policy, a.Policy) {
		t.Fatal("a password-only change did not move the revision or changed the policy", a.Revision, changed.Revision)
	}
	after := map[string]string{}
	for _, table := range tables {
		after[table] = sealed(table)
		if after[table] == before[table] {
			t.Fatal("password-only change kept the old sealed password", table)
		}
	}
	replay := mutationChange(t, f, a, mutationOperation(960), ChangeInput{OpenVPNPassword: []byte("ovpn-new-1"), AnyConnectPassword: []byte("ac-new-1"), L2TPPassword: []byte("l2tp-new-1")}).Account
	if replay.Revision != changed.Revision {
		t.Fatal("replaying the same password-only change applied it again")
	}
	if _, err := f.service.Change(f.ctx, f.token, mutationOperation(960), a.ID, a.Revision, ChangeInput{L2TPPassword: []byte("l2tp-new-2")}); err == nil {
		t.Fatal("a different password-only change reused another change's operation")
	}
	only := mutationChange(t, f, changed, mutationOperation(961), ChangeInput{L2TPPassword: []byte("l2tp-new-3")}).Account
	if only.Revision != changed.Revision+1 {
		t.Fatal("an L2TP password-only change did not move the revision")
	}
	if sealed("l2tp_accounts") == after["l2tp_accounts"] || sealed("openvpn_accounts") != after["openvpn_accounts"] || sealed("ocserv_accounts") != after["ocserv_accounts"] {
		t.Fatal("an L2TP password-only change touched other credentials or kept the old one")
	}
	if _, err := f.service.Change(f.ctx, f.token, mutationOperation(962), only.ID, only.Revision, ChangeInput{}); err == nil {
		t.Fatal("an empty change was accepted")
	}
}
