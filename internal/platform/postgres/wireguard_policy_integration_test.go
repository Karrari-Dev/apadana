package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const policyEpoch = "77777777-9999-4999-8999-777777777777"

func policyTemplate() wgpolicy.Spec {
	return wgpolicy.Spec{ConnectionMode: "unlimited", ExpiryMode: "none"}
}
func policyBuild(t *testing.T, f *cancelPGFixture, revision int64, template wgpolicy.Spec) wgpolicy.Snapshot {
	t.Helper()
	var p wgpolicy.Snapshot
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var e error
		p, e = f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: f.intent.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: policyEpoch, Generation: 1, Revision: revision}, template)
		return e
	})
	if e != nil {
		t.Fatal("synthetic policy build failed", e)
	}
	return p
}
func policyUpgrade(t *testing.T, f *cancelPGFixture, id string, template wgpolicy.Spec) (WGPlacement, wgpolicy.Snapshot) {
	t.Helper()
	var p wgpolicy.Snapshot
	var out WGPlacement
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var e error
		p, e = f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: f.intent.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: policyEpoch, Generation: 1, Revision: 1}, template)
		if e != nil {
			return e
		}
		out, e = f.store.UpdatePolicyTx(f.ctx, tx, id, 1, 1, 0, p)
		return e
	})
	if e != nil {
		t.Fatal("synthetic legacy policy upgrade failed", e)
	}
	return out, p
}
func policyRead(t *testing.T, f *cancelPGFixture) WGPolicyState {
	t.Helper()
	var state WGPolicyState
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var e error
		state, e = f.store.ReadPolicyTx(f.ctx, tx, testNode, f.intent.ResourceID)
		return e
	})
	if e != nil {
		t.Fatal("policy state unavailable", e)
	}
	return state
}

func TestWGPolicyInputBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	ctx := context.Background()
	tx := forbiddenSecretTx{}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"zero-build-binding", func() error { _, e := s.BuildPolicyTx(ctx, tx, WGPolicyBinding{}, policyTemplate()); return e }},
		{"invalid-policy-before-read", func() error {
			v := policyTemplate()
			v.ConnectionMode = "unknown"
			_, e := s.BuildPolicyTx(ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: command(1).ResourceID, Lifetime: command(1).ID, MeterEpoch: policyEpoch, Generation: 1, Revision: 1}, v)
			return e
		}},
		{"zero-provision-policy", func() error { _, e := s.ProvisionPolicyTx(ctx, tx, wgProvision(t, 1), wgpolicy.Snapshot{}); return e }},
		{"zero-update", func() error { _, e := s.UpdatePolicyTx(ctx, tx, "", 1, 1, 0, wgpolicy.Snapshot{}); return e }},
		{"zero-read", func() error { _, e := s.ReadPolicyTx(ctx, tx, "", ""); return e }},
		{"zero-first", func() error { _, e := s.ObservePolicyFirstUseTx(ctx, tx, "", "", 1, 1, 0); return e }},
		{"nil-store", func() error {
			_, e := (*WireGuardStore)(nil).BuildPolicyTx(ctx, tx, WGPolicyBinding{}, policyTemplate())
			return e
		}},
		{"nil-tx", func() error { _, e := s.ReadPolicyTx(ctx, nil, testNode, command(1).ResourceID); return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.call(), ErrWGInvalid) {
				t.Fatal("invalid metadata reached database")
			}
		})
	}
}

func TestWGPolicyFreshManagedInitialAndAtomicRollback(t *testing.T) {
	for _, name := range []string{"commit", "rollback", "missing-binding", "missing-counter"} {
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			us, _ := users.NewStore(f.pool)
			intent := wgProvision(t, 702)
			user := cancelOperation(9701)
			var owner int64
			if f.pool.QueryRow(f.ctx, `SELECT owner_id FROM user_accounts WHERE resource_id=$1`, cancelUserResource).Scan(&owner) != nil {
				t.Fatal("owner fixture missing")
			}
			tx, e := f.pool.Begin(f.ctx)
			if e != nil {
				t.Fatal("fixture tx unavailable")
			}
			defer tx.Rollback(f.ctx)
			if _, e = us.CreateTx(f.ctx, tx, users.Intent{ResourceID: user, Username: "PolicyInitialUser", OwnerID: owner, Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []string{testNode}}); e != nil {
				t.Fatal(e)
			}
			p, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: user, NodeID: testNode, ResourceID: intent.ResourceID, Lifetime: intent.CommandID, MeterEpoch: cancelOperation(9702), Generation: 1, Revision: 1}, policyTemplate())
			if e != nil {
				t.Fatal(e)
			}
			out, e := f.store.ProvisionPolicyTx(f.ctx, tx, intent, p)
			if e != nil {
				t.Fatal(e)
			}
			if !out.Policy.Valid() || out.Policy.Digest() != p.Digest() || out.Revision != 1 {
				t.Fatal("initial managed snapshot changed")
			}
			if name != "missing-binding" {
				if _, e = tx.Exec(f.ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, user, testNode, intent.ResourceID); e != nil {
					t.Fatal(e)
				}
			}
			if name != "missing-counter" {
				if e = dispatchRegister(f.ctx, f.pool, tx, intent.CommandID, user); e != nil {
					t.Fatal(e)
				}
			}
			if name == "rollback" {
				if tx.Rollback(f.ctx) != nil {
					t.Fatal("rollback failed")
				}
				var rows int
				if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM user_accounts WHERE resource_id=$1)+(SELECT count(*) FROM wireguard_user_meters WHERE user_id=$1)+(SELECT count(*) FROM sync_commands WHERE id=$2)+(SELECT count(*) FROM protocol_secrets WHERE secret_id=$3)`, user, intent.CommandID, intent.PSKBinding.SecretID).Scan(&rows) != nil || rows != 0 {
					t.Fatal("caller rollback leaked policy/user/queue/secret")
				}
				return
			}
			if name == "missing-binding" || name == "missing-counter" {
				if tx.Commit(f.ctx) == nil {
					t.Fatal("incomplete policy/user/accounting proof committed")
				}
				var rows int
				if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM sync_commands WHERE id=$1`, intent.CommandID).Scan(&rows) != nil || rows != 0 {
					t.Fatal("failed commit retained provisional policy command")
				}
				return
			}
			if tx.Commit(f.ctx) != nil {
				t.Fatal("genuine deferred managed initial transaction did not commit")
			}
			stored, e := f.store.Get(f.ctx, testNode, intent.ResourceID)
			if e != nil || stored.Policy.Digest() != p.Digest() {
				t.Fatal("managed initial not durable")
			}
			if e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.ProvisionPolicyTx(f.ctx, tx, intent, p); return e }); e != nil {
				t.Fatal("exact initial replay failed", e)
			}
			bad := p.Spec()
			speed := int64(123)
			bad.SpeedKbps = &speed
			changed, _ := wgpolicy.New(bad)
			if e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.ProvisionPolicyTx(f.ctx, tx, intent, changed); return e }); !errors.Is(e, ErrWGConflict) {
				t.Fatal("changed policy reused initial command identity")
			}
		})
	}
}

func TestWGPolicyUpdateLifetimeMaterialFloorsAndReplay(t *testing.T) {
	f := cancelPGSetup(t)
	initial := wgClaimOne(t, f.pool, f.ctx, testNode)
	_ = wgComplete(t, f.store, f.pool, f.ctx, initial)
	if _, e := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{{Lifetime: initial.ID, Sequence: 2, UploadBytes: 73, DownloadBytes: 191}}); e != nil {
		t.Fatal(e)
	}

	otherLife := "synthetic-openvpn-policy-metric"
	if _, e := NewAccountingStore(f.pool).RegisterLifetime(f.ctx, CounterBinding{Lifetime: otherLife, NodeID: testNode, UserID: cancelUserResource, Protocol: "openvpn"}, accounting.Sample{Lifetime: otherLife, Sequence: 1}); e != nil {
		t.Fatal(e)
	}
	if _, e := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{{Lifetime: otherLife, Sequence: 2, UploadBytes: 5000, DownloadBytes: 9000}}); e != nil {
		t.Fatal(e)
	}
	template := policyTemplate()
	speed, quota := int64(5000), int64(1000000)
	template.SpeedKbps = &speed
	template.VolumeBytes = &quota
	updated, p := policyUpgrade(t, f, cancelOperation(9710), template)
	if updated.Generation != 1 || updated.Revision != 2 || updated.CredentialRevision != 1 || updated.PublicKey != f.placement.PublicKey || updated.AddressIPv4 != f.placement.AddressIPv4 || updated.PSKRef != f.placement.PSKRef || updated.PrivateRef != f.placement.PrivateRef {
		t.Fatal("policy update changed credential/address/counter identity")
	}
	if p.Spec().KnownSpentUpload != 73 || p.Spec().KnownSpentDownload != 191 {
		t.Fatal("policy floor is not native WG PG metric")
	}
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	m := dispatchRead(t, f, d)
	if m.Lifetime != initial.ID || m.PSKBinding != f.intent.PSKBinding || m.PSKEnvelope != f.intent.PSKEnvelope || m.Policy.Digest() != p.Digest() {
		t.Fatal("policy ensure allocated a new lifetime or wrong material")
	}
	current := wgComplete(t, f.store, f.pool, f.ctx, d)
	if current.State != "active" {
		t.Fatal("policy ACK did not commit active")
	}
	if _, e := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{{Lifetime: initial.ID, Sequence: 3, UploadBytes: 100, DownloadBytes: 300}}); e != nil {
		t.Fatal(e)
	}
	before := policyRead(t, f)
	for range 2 {
		if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			out, e := f.store.UpdatePolicyTx(f.ctx, tx, d.ID, 1, 1, 0, p)
			if e == nil && (out.Revision != 2 || out.Policy.Digest() != p.Digest()) {
				t.Fatal("retry moved desired policy")
			}
			return e
		}); e != nil {
			t.Fatal("historical exact policy replay failed after floor progress", e)
		}
	}
	_ = wgComplete(t, f.store, f.pool, f.ctx, initial)
	after := policyRead(t, f)
	if before.CommandID != after.CommandID || before.Snapshot.Digest() != after.Snapshot.Digest() {
		t.Fatal("old receipt rewound policy")
	}
	bad := p.Spec()
	bad.SpeedKbps = &quota
	changed, _ := wgpolicy.New(bad)
	if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.UpdatePolicyTx(f.ctx, tx, d.ID, 1, 1, 0, changed); return e }); !errors.Is(e, ErrWGConflict) {
		t.Fatal("same policy operation adopted changed intent")
	}
	var lifetimes int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM accounting_lifetimes WHERE user_id=$1 AND protocol='wireguard'`, cancelUserResource).Scan(&lifetimes) != nil || lifetimes != 1 {
		t.Fatal("policy update made a counter reset epoch")
	}
}

func TestWGPolicyFirstUseOnceAndSameMetric(t *testing.T) {
	f := cancelPGSetup(t)
	base := wgClaimOne(t, f.pool, f.ctx, testNode)
	_ = wgComplete(t, f.store, f.pool, f.ctx, base)
	template := policyTemplate()
	template.ExpiryMode = "first_connection"
	template.FirstObservedDays = 3
	_, p := policyUpgrade(t, f, cancelOperation(9720), template)
	call := func(at int64) (WGPolicyState, error) {
		var out WGPolicyState
		e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			var e error
			out, e = f.store.ObservePolicyFirstUseTx(f.ctx, tx, testNode, f.intent.ResourceID, 1, 1, at)
			return e
		})
		return out, e
	}
	if _, e := call(1794300000); !errors.Is(e, ErrWGConflict) {
		t.Fatal("zero observation started expiry")
	}
	if _, e := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{{Lifetime: base.ID, Sequence: 2, UploadBytes: 1, DownloadBytes: 2}}); e != nil {
		t.Fatal(e)
	}
	first, e := call(1794300000)
	if e != nil || first.FirstObservedUnix != 1794300000 || first.EffectiveDeadlineUnix != 1794300000+3*86400 || first.Snapshot.Digest() != p.Digest() {
		t.Fatal("native first-use CAS did not preserve immutable snapshot", e)
	}
	again, e := call(1794400000)
	if e != nil || again.FirstObservedUnix != first.FirstObservedUnix || again.EffectiveDeadlineUnix != first.EffectiveDeadlineUnix {
		t.Fatal("retry extended first-connection expiry")
	}
	started := policyBuild(t, f, 2, template)
	if started.Spec().FirstObservedUnix != first.FirstObservedUnix || started.Spec().DeadlineUnix != first.EffectiveDeadlineUnix || started.Spec().KnownSpentUpload != 1 || started.Spec().KnownSpentDownload != 2 {
		t.Fatal("new publication forgot meter's first-use or native floors")
	}
}

func TestWGPolicyManagedSuspendResumeRekeyRetainsMeter(t *testing.T) {
	f := cancelPGSetup(t)
	base := wgClaimOne(t, f.pool, f.ctx, testNode)
	_ = wgComplete(t, f.store, f.pool, f.ctx, base)
	_, p := policyUpgrade(t, f, cancelOperation(9730), policyTemplate())
	policyDelivery := wgClaimOne(t, f.pool, f.ctx, testNode)
	active := wgComplete(t, f.store, f.pool, f.ctx, policyDelivery)
	_ = wgSuspend(t, f.store, f.pool, f.ctx, active, cancelOperation(9731))
	remove := wgClaimOne(t, f.pool, f.ctx, testNode)
	if m := dispatchRead(t, f, remove); m.Lifetime != base.ID || m.Policy.Digest() != p.Digest() {
		t.Fatal("managed suspend changed policy/lifetime")
	}
	disabled := wgComplete(t, f.store, f.pool, f.ctx, remove)
	next := wgResumeIntent(t, f.store, f.ctx, disabled, f.intent, f.box, cancelOperation(9732))
	if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, e := f.store.ResumeTx(f.ctx, tx, next, disabled.Generation, disabled.Revision); e != nil {
			return e
		}
		return dispatchRegister(f.ctx, f.pool, tx, next.CommandID, cancelUserResource)
	}); e != nil {
		t.Fatal("managed resume failed", e)
	}
	resumedDelivery := wgClaimOne(t, f.pool, f.ctx, testNode)
	m := dispatchRead(t, f, resumedDelivery)
	if m.Lifetime != next.CommandID || m.Policy.Spec().MeterEpoch != policyEpoch || m.Policy.Spec().Revision != 1 || m.Policy.Spec().Generation != 2 {
		t.Fatal("managed resume reset policy meter or lifetime binding")
	}
	active = wgComplete(t, f.store, f.pool, f.ctx, resumedDelivery)
	newer := wgRekeyIntent(t, active, next, f.box, cancelOperation(9733))
	if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, e := f.store.RekeyTx(f.ctx, tx, newer, cancelOperation(9734), active.Generation, active.Revision); e != nil {
			return e
		}
		return dispatchRegister(f.ctx, f.pool, tx, newer.CommandID, cancelUserResource)
	}); e != nil {
		t.Fatal("managed rekey failed", e)
	}
	oldRemove := wgClaimOne(t, f.pool, f.ctx, testNode)
	_ = wgComplete(t, f.store, f.pool, f.ctx, oldRemove)
	newEnsure := wgClaimOne(t, f.pool, f.ctx, testNode)
	m = dispatchRead(t, f, newEnsure)
	if m.Lifetime != newer.CommandID || m.Policy.Spec().MeterEpoch != policyEpoch || m.Policy.Spec().Generation != 3 || m.Policy.Spec().Revision != 1 {
		t.Fatal("managed rekey reset meter/policy")
	}
	_ = wgComplete(t, f.store, f.pool, f.ctx, newEnsure)
	for _, old := range []Delivery{base, policyDelivery, remove, resumedDelivery, oldRemove} {
		_ = wgComplete(t, f.store, f.pool, f.ctx, old)
	}
	state := policyRead(t, f)
	if state.CommandID != newEnsure.ID || state.Snapshot.Spec().MeterEpoch != policyEpoch {
		t.Fatal("historical ACK rewound current policy")
	}
}

func TestWGPolicyConcurrentExactAndConflict(t *testing.T) {
	for _, exact := range []bool{true, false} {
		name := "different"
		if exact {
			name = "exact"
		}
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			p := policyBuild(t, f, 1, policyTemplate())
			start := make(chan struct{})
			out := make(chan error, 2)
			var ready sync.WaitGroup
			ready.Add(2)
			for i := 0; i < 2; i++ {
				go func(i int) {
					ready.Done()
					<-start
					id := cancelOperation(9740)
					if !exact {
						id = cancelOperation(9740 + i)
					}
					out <- pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.UpdatePolicyTx(f.ctx, tx, id, 1, 1, 0, p); return e })
				}(i)
			}
			ready.Wait()
			close(start)
			a, b := <-out, <-out
			if exact {
				if a != nil || b != nil {
					t.Fatal("exact concurrent policy replay conflicted", a, b)
				}
			} else if !(a == nil && errors.Is(b, ErrWGConflict) || b == nil && errors.Is(a, ErrWGConflict)) {
				t.Fatal("different concurrent policies bypassed CAS", a, b)
			}
		})
	}
}

func TestWGPolicyMissingBindingAndStorageReject(t *testing.T) {
	for _, name := range []string{"foreign-user", "foreign-node", "wrong-epoch", "missing-native-total"} {
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			_ = policyBuild(t, f, 1, policyTemplate())
			b := WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: f.intent.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: policyEpoch, Generation: 1, Revision: 1}
			switch name {
			case "foreign-user":
				b.UserID = cancelOperation(9750)
			case "foreign-node":
				b.NodeID = otherNode
			case "wrong-epoch":
				b.MeterEpoch = cancelOperation(9751)
			case "missing-native-total":
				if _, e := f.pool.Exec(f.ctx, `DELETE FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`, cancelUserResource); e != nil {
					t.Fatal(e)
				}
			}
			if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.BuildPolicyTx(f.ctx, tx, b, policyTemplate()); return e }); e == nil {
				t.Fatal("unknown/fenced policy source accepted")
			}
		})
	}
}

func TestWGPolicyBuildsTheMainPolicyForAUserWithASecondaryLocation(t *testing.T) {
	f := cancelPGSetup(t)
	_ = policyBuild(t, f, 1, policyTemplate())
	if _, e := f.pool.Exec(f.ctx, `INSERT INTO user_locations(id,node_id,name,is_main) VALUES(2,$1,'Synthetic remote',false);`, otherNode); e != nil {
		t.Fatal(e)
	}
	if _, e := f.pool.Exec(f.ctx, `INSERT INTO user_assignments(resource_id,node_id,desired) VALUES($1,$2,true)`, cancelUserResource, otherNode); e != nil {
		t.Fatal(e)
	}
	b := WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: f.intent.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: policyEpoch, Generation: 1, Revision: 1}
	if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, e := f.store.BuildPolicyTx(f.ctx, tx, b, policyTemplate()); return e }); e != nil {
		t.Fatal("a user with a secondary location lost its main-node policy", e)
	}
}

func TestWGPolicyDatabaseImmutableAndNoLegacyWeakening(t *testing.T) {
	for _, name := range []string{"snapshot-update", "snapshot-delete", "meter-rebind", "head-delete", "head-rewind", "strip-v2", "legacy-revision2", "first-without-native"} {
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			if name == "legacy-revision2" {
				e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					v := f.placement
					v.Revision = 2
					c, e := wgCommand(v, cancelOperation(9769), "ensure")
					if e != nil {
						return e
					}
					if _, e = PublishTx(f.ctx, tx, c); e != nil {
						return e
					}
					_, e = tx.Exec(f.ctx, `UPDATE wireguard_placements SET revision=2,command_id=$3 WHERE node_id=$1 AND resource_id=$2`, testNode, f.intent.ResourceID, c.ID)
					return e
				})
				if e == nil {
					t.Fatal("legacy active/pending revision constraint weakened")
				}
				return
			}
			_, _ = policyUpgrade(t, f, cancelOperation(9760), policyTemplate())
			if name == "head-rewind" {
				p := policyBuild(t, f, 2, policyTemplate())
				if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					_, e := f.store.UpdatePolicyTx(f.ctx, tx, cancelOperation(9762), 1, 2, 1, p)
					return e
				}); e != nil {
					t.Fatal("second real policy fixture failed", e)
				}
			}
			before := policyRead(t, f)
			var e error
			switch name {
			case "snapshot-update":
				_, e = f.pool.Exec(f.ctx, `UPDATE wireguard_policy_commands SET policy_json=convert_to('{}','UTF8') WHERE command_id=$1`, before.CommandID)
			case "snapshot-delete":
				_, e = f.pool.Exec(f.ctx, `DELETE FROM wireguard_policy_commands WHERE command_id=$1`, before.CommandID)
			case "meter-rebind":
				_, e = f.pool.Exec(f.ctx, `UPDATE wireguard_user_meters SET meter_epoch=$2 WHERE user_id=$1`, cancelUserResource, cancelOperation(9761))
			case "first-without-native":
				_, e = f.pool.Exec(f.ctx, `UPDATE wireguard_user_meters SET first_observed_unix=1794300000 WHERE user_id=$1`, cancelUserResource)
			case "head-delete":
				_, e = f.pool.Exec(f.ctx, `DELETE FROM wireguard_policy_heads WHERE node_id=$1 AND resource_id=$2`, testNode, f.intent.ResourceID)
			case "head-rewind":
				_, e = f.pool.Exec(f.ctx, `UPDATE wireguard_policy_heads SET command_id=$3 WHERE node_id=$1 AND resource_id=$2`, testNode, f.intent.ResourceID, cancelOperation(9760))
			case "strip-v2":
				_, e = f.pool.Exec(f.ctx, `UPDATE sync_commands SET payload=json_build_object('kind','wireguard.peer.v1') WHERE id=$1`, before.CommandID)
			}
			if e == nil {
				t.Fatal("immutable policy or genuine head could be changed")
			}
			after := policyRead(t, f)
			if before.CommandID != after.CommandID || before.Snapshot.Digest() != after.Snapshot.Digest() {
				t.Fatal("failed mutation changed policy")
			}
		})
	}
}

func TestWGPolicyCallerRollbackRetainsPriorPolicy(t *testing.T) {
	f := cancelPGSetup(t)
	p := policyBuild(t, f, 1, policyTemplate())
	before := append([]byte(nil), f.snapshot(t)...)
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.UpdatePolicyTx(f.ctx, tx, cancelOperation(9770), 1, 1, 0, p); e != nil {
		_ = tx.Rollback(f.ctx)
		t.Fatal(e)
	}
	_ = tx.Rollback(f.ctx)
	if !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("caller rollback leaked desired command")
	}
	var count int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM wireguard_policy_commands`).Scan(&count) != nil || count != 0 {
		t.Fatal("caller rollback leaked immutable policy")
	}
}

func TestWGPolicyStorageErrorsAreSanitized(t *testing.T) {
	f := cancelPGSetup(t)
	_, _ = policyUpgrade(t, f, cancelOperation(9790), policyTemplate())
	if _, e := f.pool.Exec(f.ctx, `ALTER TABLE wireguard_policy_commands RENAME TO policy_private_error_marker`); e != nil {
		t.Fatal(e)
	}
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		out, e := f.store.ReadPolicyTx(f.ctx, tx, testNode, f.intent.ResourceID)
		if out.Snapshot.Valid() || out.CommandID != "" {
			t.Fatal("failed policy read returned state")
		}
		return e
	})
	if !errors.Is(e, ErrWGStorage) || strings.Contains(e.Error(), "policy_private_error_marker") {
		t.Fatal("policy storage error not fixed/sanitized")
	}
}
func TestWGPolicyCancelledBeforeDatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	if _, e := s.ReadPolicyTx(ctx, forbiddenSecretTx{}, testNode, command(1).ResourceID); !errors.Is(e, context.Canceled) {
		t.Fatal("policy cancellation reached database")
	}
}

func TestWGPolicyDeferredForeignUserCannotCommit(t *testing.T) {
	f := cancelPGSetup(t)
	us, _ := users.NewStore(f.pool)
	otherUser := cancelOperation(9791)
	var owner int64
	if f.pool.QueryRow(f.ctx, `SELECT owner_id FROM user_accounts WHERE resource_id=$1`, cancelUserResource).Scan(&owner) != nil {
		t.Fatal("fixture owner missing")
	}
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(f.ctx)
	if _, e = us.CreateTx(f.ctx, tx, users.Intent{ResourceID: otherUser, Username: "ForeignPolicyUser", OwnerID: owner, Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []string{testNode}}); e != nil {
		t.Fatal(e)
	}

	foreignLifetime := cancelOperation(9794)
	if _, e = NewAccountingStore(f.pool).RegisterLifetimeBatchTx(f.ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: foreignLifetime, NodeID: testNode, UserID: otherUser, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: foreignLifetime, Sequence: 1}}}); e != nil {
		t.Fatal("foreign user's independent accounting fixture failed")
	}
	p, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: otherUser, NodeID: testNode, ResourceID: f.intent.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: cancelOperation(9792), Generation: 1, Revision: 1}, policyTemplate())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.UpdatePolicyTx(f.ctx, tx, cancelOperation(9793), 1, 1, 0, p); e != nil {
		t.Fatal("fixture could not reach deferred ownership boundary", e)
	}
	e = tx.Commit(f.ctx)
	var rejected *pgconn.PgError
	if !errors.As(e, &rejected) || rejected.Code != "23514" || rejected.Message != "wireguard policy lacks genuine command lineage" {
		t.Fatal("foreign user policy did not reach the exact deferred ownership guard")
	}
	var count int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM sync_commands WHERE id=$1`, cancelOperation(9793)).Scan(&count) != nil || count != 0 {
		t.Fatal("rejected ownership transaction leaked queue intent")
	}
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM user_accounts WHERE resource_id=$1)+(SELECT count(*) FROM accounting_lifetimes WHERE lifetime=$2)+(SELECT count(*) FROM wireguard_user_meters WHERE user_id=$1)`, otherUser, foreignLifetime).Scan(&count) != nil || count != 0 {
		t.Fatal("rejected ownership transaction retained provisional user/accounting/meter state")
	}
}

func TestWGPolicyExistingUnregisteredPeerIsNotZero(t *testing.T) {
	f := cancelPGSetupMode(t, false, false)
	if e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: f.intent.ResourceID, Lifetime: f.intent.CommandID, MeterEpoch: policyEpoch, Generation: 1, Revision: 1}, policyTemplate())
		return e
	}); !errors.Is(e, ErrWGStorage) {
		t.Fatal("existing unknown native metric was treated as zero", e)
	}
}

func TestWGPolicyConcurrentFirstUseOnce(t *testing.T) {
	f := cancelPGSetup(t)
	template := policyTemplate()
	template.ExpiryMode = "first_connection"
	template.FirstObservedDays = 2
	_, _ = policyUpgrade(t, f, cancelOperation(9795), template)
	if _, e := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{{Lifetime: f.intent.CommandID, Sequence: 2, UploadBytes: 1}}); e != nil {
		t.Fatal(e)
	}
	type result struct {
		first, deadline int64
		err             error
	}
	out := make(chan result, 2)
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			ready.Done()
			<-start
			var state WGPolicyState
			e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				var e error
				state, e = f.store.ObservePolicyFirstUseTx(f.ctx, tx, testNode, f.intent.ResourceID, 1, 1, 1794300000+int64(i))
				return e
			})
			out <- result{state.FirstObservedUnix, state.EffectiveDeadlineUnix, e}
		}(i)
	}
	ready.Wait()
	close(start)
	a, b := <-out, <-out
	if a.err != nil || b.err != nil || a.first != b.first || a.deadline != b.deadline || a.deadline != a.first+2*86400 || (a.first != 1794300000 && a.first != 1794300001) {
		t.Fatal("concurrent native first observations extended/reset deadline", a.err, b.err)
	}
}
