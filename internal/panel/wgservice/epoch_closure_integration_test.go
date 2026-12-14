package wgservice

import (
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/secretbox"
	"github.com/jackc/pgx/v5"
	"testing"
)

func TestManagedEpochClosurePGDisableEditReenableCurrentPolicy(t *testing.T) {
	f, a, old, _ := serviceEpochPG(t, wgServicePGInput())
	disabled := mutationChange(t, f, a, mutationOperation(17501), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	closed := f.peer(t, disabled, old.NodeID)
	if closed.State != "epoch_disabled" {
		t.Fatal("disable did not record epoch closure")
	}
	f.counts(t, map[string]int{"sync_commands": 1, "accounting_lifetimes": 1, "wireguard_epoch_closures": 1, "user_wireguard_action_epoch_closures": 1, "wireguard_cancellations": 0})
	speed := int64(3333)
	edited := mutationChange(t, f, disabled, mutationOperation(17502), ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}}}).Account
	f.counts(t, map[string]int{"sync_commands": 1, "protocol_secrets": 2})
	resumed := mutationChange(t, f, edited, mutationOperation(17503), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
	fresh := f.peer(t, resumed, old.NodeID)
	if fresh.Generation != old.Generation+1 || fresh.PublicKey != old.PublicKey || fresh.AddressIPv4 != old.AddressIPv4 || fresh.CredentialRevision != old.CredentialRevision || fresh.Policy.Spec().MeterEpoch != old.Policy.Spec().MeterEpoch || fresh.Policy.Spec().SpeedKbps == nil || *fresh.Policy.Spec().SpeedKbps != speed || fresh.Policy.Spec().KnownSpentUpload != 17 || fresh.Policy.Spec().KnownSpentDownload != 19 {
		t.Fatal("reenable did not preserve identity/current policy/usage")
	}
	for _, pair := range [][2]secretbox.Binding{func() [2]secretbox.Binding {
		x, _ := placementBindings(old)
		y, _ := placementBindings(fresh)
		return [2]secretbox.Binding{x, y}
	}(), func() [2]secretbox.Binding {
		_, x := placementBindings(old)
		_, y := placementBindings(fresh)
		return [2]secretbox.Binding{x, y}
	}()} {
		x, e := f.secrets.Get(f.ctx, pair[0])
		if e != nil {
			t.Fatal("old material", e)
		}
		y, e := f.secrets.Get(f.ctx, pair[1])
		if e != nil {
			t.Fatal("new material", e)
		}
		a, e := f.box.Open(pair[0], x)
		if e != nil {
			t.Fatal("old material", e)
		}
		b, e := f.box.Open(pair[1], y)
		same := e == nil && a == b
		clear(a[:])
		clear(b[:])
		if !same {
			t.Fatal("resume regenerated secret")
		}
	}
	f.complete(t, old.NodeID)
	replay, e := f.service.Change(f.ctx, f.token, mutationOperation(17501), a.ID, a.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
	if e != nil || !replay.Replay {
		t.Fatal("historical disabled action lost closure proof", e)
	}
	if p := f.peer(t, resumed, old.NodeID); p.Generation != fresh.Generation || p.State != "active" {
		t.Fatal("old action replay regressed current peer")
	}
	f.counts(t, map[string]int{"sync_commands": 2, "accounting_lifetimes": 2, "protocol_secrets": 4, "wireguard_epoch_closures": 1})
}
func TestManagedEpochClosurePGDeleteRetiresWithoutNativeReceipt(t *testing.T) {
	for _, mode := range []string{"active-lost", "already-epoch-disabled"} {
		t.Run(mode, func(t *testing.T) {
			f, a, old, _ := serviceEpochPG(t, wgServicePGInput())
			if mode == "already-epoch-disabled" {
				a = mutationChange(t, f, a, mutationOperation(17510), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
			}
			result, e := f.service.Delete(f.ctx, f.token, mutationOperation(17511), a.ID, a.Revision)
			if e != nil || !result.Account.Deleted {
				t.Fatal("delete lost peer", e)
			}
			var state string
			var terminal bool
			if e = f.pool.QueryRow(f.ctx, `SELECT state FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2`, old.NodeID, old.ResourceID).Scan(&state); e != nil || state != "epoch_retired" {
				t.Fatal("loss retirement missing", e)
			}
			_ = f.pool.QueryRow(f.ctx, `SELECT terminal FROM accounting_lifetimes WHERE lifetime=$1`, old.Command.ID).Scan(&terminal)
			if terminal {
				t.Fatal("delete minted terminal")
			}
			f.counts(t, map[string]int{"sync_commands": 1, "accounting_lifetimes": 1, "protocol_secrets": 2, "wireguard_key_claims": 0, "wireguard_cancellations": 0})
			replay, e := f.service.Delete(f.ctx, f.token, mutationOperation(17511), a.ID, a.Revision)
			if e != nil || !replay.Replay {
				t.Fatal("delete epoch proof replay", e)
			}
		})
	}
}
func TestManagedEpochClosurePGFiniteGapReenableKnownContinuity(t *testing.T) {
	input := wgServicePGInput()
	q := int64(9999)
	input.Policy.VolumeBytes = &q
	f, a, old, digest := serviceEpochPG(t, input)
	disabled := mutationChange(t, f, a, mutationOperation(17520), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	history := mutationPGSnapshot(t, f, []string{"wireguard_native_epoch_losses", "wireguard_accounting_gaps"})
	result, e := f.service.Change(f.ctx, f.token, mutationOperation(17521), a.ID, disabled.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: true}})
	if e != nil || result.Replay || !result.Account.Active || result.Account.Revision != disabled.Revision+1 {
		t.Fatal("known-counter continuity did not atomically reenable desired intent", e)
	}
	fresh := f.peer(t, result.Account, old.NodeID)
	policy := fresh.Policy.Spec()
	if fresh.State != "pending" || fresh.Generation != old.Generation+1 || fresh.Revision != 1 || fresh.Command.ID == old.Command.ID || fresh.PublicKey != old.PublicKey || fresh.AddressIPv4 != old.AddressIPv4 || fresh.CredentialRevision != old.CredentialRevision || policy.MeterEpoch != old.Policy.Spec().MeterEpoch || policy.VolumeBytes == nil || *policy.VolumeBytes != q || policy.KnownSpentUpload != 17 || policy.KnownSpentDownload != 19 || policy.FirstObservedUnix != 0 || policy.DeadlineUnix != 0 {
		t.Fatal("reenable changed stable identity, known usage, quota or unknown first-use")
	}
	knownContinuitySameMaterial(t, f, old, fresh)
	mutationBaseline(t, f, result.Account, fresh)
	var sequence, upload, download, first, continuity int64
	var terminal bool
	if e = f.pool.QueryRow(f.ctx, `SELECT sequence,upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1`, old.Command.ID).Scan(&sequence, &upload, &download, &terminal); e != nil || sequence != 2 || upload != 17 || download != 19 || terminal {
		t.Fatal("reenable reset the old observed lifetime or fabricated a final sample")
	}
	if e = f.pool.QueryRow(f.ctx, `SELECT first_observed_unix FROM wireguard_user_meters WHERE user_id=$1 AND meter_epoch=$2`, a.ResourceID, policy.MeterEpoch).Scan(&first); e != nil || first != 0 {
		t.Fatal("reenable invented a first-use observation")
	}
	if e = f.pool.QueryRow(f.ctx, `SELECT continuity_version FROM wireguard_native_epoch_recoveries WHERE loss_digest=$1 AND command_id=$2`, digest[:], fresh.Command.ID).Scan(&continuity); e != nil || continuity != wgepoch.KnownContinuityVersion {
		t.Fatal("reenable lacks the committed owner continuity witness")
	}
	mutationUnchanged(t, f, history)
	f.counts(t, map[string]int{"sync_commands": 2, "accounting_lifetimes": 2, "protocol_secrets": 4, "wireguard_epoch_closures": 1, "wireguard_native_epoch_recoveries": 1, "wireguard_cancellations": 0})
	beforeReplay := mutationFullSnapshot(t, f)
	for table, h := range mutationPGSnapshot(t, f, []string{"wireguard_native_epoch_losses", "wireguard_accounting_gaps", "wireguard_native_epoch_recoveries", "wireguard_epoch_closures", "user_wireguard_action_epoch_closures"}) {
		beforeReplay[table] = h
	}
	replay, e := f.service.Change(f.ctx, f.token, mutationOperation(17521), a.ID, disabled.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: true}})
	if e != nil || !replay.Replay || replay.Account.Revision != result.Account.Revision || !replay.Account.Active {
		t.Fatal("exact known-continuity enable replay changed desired state", e)
	}
	mutationUnchanged(t, f, beforeReplay)
}
func TestManagedEpochClosurePGAuditTamperRejected(t *testing.T) {
	f, a, old, _ := serviceEpochPG(t, wgServicePGInput())
	mutationChange(t, f, a, mutationOperation(17530), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := tx.Exec(f.ctx, `DELETE FROM user_wireguard_action_epoch_closures WHERE operation_id=$1`, mutationOperation(17530))
		return e
	})
	if e == nil {
		t.Fatal("epoch user audit history mutable")
	}
	_ = old
}
