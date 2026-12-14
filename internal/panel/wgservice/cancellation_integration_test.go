package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
)

func assertCancelledZero(t *testing.T, f *wgServicePGFixture, p postgres.WGPlacement, retire bool) {
	t.Helper()
	var valid bool
	err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(
 SELECT 1 FROM accounting_lifetimes a JOIN sync_commands c ON c.id::text=a.lifetime
 WHERE a.lifetime=$1 AND a.sequence=2 AND a.terminal AND a.upload_bytes=0 AND a.download_bytes=0
 AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal
 AND c.state='superseded' AND c.attempts=0 AND c.operation='ensure' AND c.lease_token IS NULL AND c.lease_until IS NULL AND c.completed_lease_token IS NULL
)`, p.Command.ID).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("never-dispatched zero epoch was not separately closed")
	}
	var state string
	err = f.pool.QueryRow(f.ctx, `SELECT state FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2`, p.NodeID, p.ResourceID).Scan(&state)
	want := "cancelled_disabled"
	if retire {
		want = "cancelled_retired"
	}
	if err != nil || state != want {
		t.Fatal("cancellation was confused with native application")
	}
}

func TestServicePGNeverDispatchedDeleteHasNoNativeRemoval(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	initial := f.peer(t, a, wgServicePGNodeOne)
	op := mutationOperation(401)
	r, err := f.service.Delete(f.ctx, f.token, op, a.ID, a.Revision)
	if err != nil || !r.Account.Deleted || r.Replay {
		t.Fatal("pending delete did not atomically close never-dispatched user", err)
	}
	assertCancelledZero(t, f, initial, true)
	q := postgres.NewQueue(f.pool)
	claimed, err := q.Claim(f.ctx, initial.NodeID, 100, time.Minute)
	if err != nil || len(claimed) != 0 {
		t.Fatal("cancelled ensure/removal remained deliverable")
	}
	f.counts(t, map[string]int{"sync_commands": 1, "wireguard_cancellations": 1, "user_wireguard_action_cancellations": 1})
	var cancellation string
	if err := f.pool.QueryRow(f.ctx, `SELECT cancellation_id::text FROM user_wireguard_action_cancellations WHERE operation_id=$1`, op).Scan(&cancellation); err != nil {
		t.Fatal("accepted delete lost its distinct cancellation witness")
	}
	before := mutationFullSnapshot(t, f)
	if replay, err := f.service.Delete(f.ctx, f.token, op, a.ID, a.Revision); err != nil || !replay.Replay || !replay.Account.Deleted {
		t.Fatal("exact cancelled delete replay failed")
	}
	mutationUnchanged(t, f, before)
}

func TestServicePGNeverDispatchedDisableResumeAndHistoricalReplay(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	initial := f.peer(t, a, wgServicePGNodeOne)
	disable := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	op := mutationOperation(411)
	disabled := mutationChange(t, f, a, op, disable).Account
	assertCancelledZero(t, f, initial, false)
	enabled := mutationChange(t, f, disabled, mutationOperation(412), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
	resumed := f.peer(t, a, wgServicePGNodeOne)
	if resumed.State != "pending" || resumed.Generation != 2 || resumed.ResourceID != initial.ResourceID || resumed.PublicKey != initial.PublicKey || resumed.AddressIPv4 != initial.AddressIPv4 || resumed.CredentialRevision != initial.CredentialRevision {
		t.Fatal("cancelled resume did not preserve original reserved identity")
	}
	oldConfig := func(p postgres.WGPlacement) wireMaterial {
		psk, priv := placementBindings(p)
		pe, err := f.secrets.Get(f.ctx, psk)
		if err != nil {
			t.Fatal(err)
		}
		ce, err := f.secrets.Get(f.ctx, priv)
		if err != nil {
			t.Fatal(err)
		}
		pv, err := f.box.Open(psk, pe)
		if err != nil {
			t.Fatal(err)
		}
		cv, err := f.box.Open(priv, ce)
		if err != nil {
			t.Fatal(err)
		}
		return wireMaterial{pv, cv}
	}
	original, current := oldConfig(initial), oldConfig(resumed)
	if original != current {
		t.Fatal("resume regenerated private keys or PSK")
	}
	clear(original[0][:])
	clear(original[1][:])
	clear(current[0][:])
	clear(current[1][:])
	mutationBaseline(t, f, enabled, resumed)
	before := mutationFullSnapshot(t, f)
	if replay, err := f.service.Change(f.ctx, f.token, op, a.ID, a.Revision, disable); err != nil || !replay.Replay || !replay.Account.Active || replay.Account.Revision != enabled.Revision {
		t.Fatal("old cancelled-disable replay changed current resumed desired state")
	}
	mutationUnchanged(t, f, before)
}

type wireMaterial [2][32]byte

func TestServicePGAmbiguousPendingDeleteIsStoredAndDeferred(t *testing.T) {
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	for _, mode := range []string{"leased", "queued-after-attempt", "pending-resume"} {
		t.Run(mode, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			q := postgres.NewQueue(f.pool)
			if mode == "pending-resume" {
				f.complete(t, wgServicePGNodeOne)
				a = mutationChange(t, f, a, mutationOperation(421), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
				f.complete(t, wgServicePGNodeOne)
				a = mutationChange(t, f, a, mutationOperation(422), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
			} else {
				d, err := q.Claim(f.ctx, wgServicePGNodeOne, 1, time.Minute)
				if err != nil || len(d) != 1 {
					t.Fatal("synthetic prior dispatch unavailable")
				}
				if mode == "queued-after-attempt" {
					if err := q.Fail(f.ctx, d[0].NodeID, d[0].ID, d[0].LeaseToken, "test_transient", time.Second); err != nil {
						t.Fatal(err)
					}
				}
			}
			peer := f.peer(t, a, wgServicePGNodeOne)
			r, err := f.service.Delete(f.ctx, f.token, mutationOperation(423), a.ID, a.Revision)
			if err != nil || !r.Account.Deleted {
				t.Fatal("delete while a lifetime is still in flight was refused", err)
			}
			if p, e := f.wg.Get(f.ctx, peer.NodeID, peer.ResourceID); e != nil || !samePlacement(p, peer) {
				t.Fatal("unproven pending lifetime was accepted as zero/native-remove")
			}
			var deferred bool
			if err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_converge WHERE user_id=$1)`, a.ID).Scan(&deferred); err != nil || !deferred {
				t.Fatal("delete was not deferred", err)
			}
		})
	}
}
