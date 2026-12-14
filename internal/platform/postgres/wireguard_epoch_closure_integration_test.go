package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"github.com/jackc/pgx/v5"
)

func epochClosedPG(t *testing.T, retire bool) (*cancelPGFixture, WGPlacement, [32]byte) {
	t.Helper()
	f, old, fact := epochPG(t, policyTemplate())
	_, e := f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=false,deleted=$2 WHERE resource_id=$1`, cancelUserResource, retire)
	if e != nil {
		t.Fatal("negative desired fixture", e)
	}
	d, e := epochRecord(t, f, fact)
	if e != nil {
		t.Fatal("negative loss record", e)
	}
	p, e := f.store.Get(f.ctx, testNode, old.ResourceID)
	if e != nil {
		t.Fatal("closed placement", e)
	}
	want := "epoch_disabled"
	if retire {
		want = "epoch_retired"
	}
	if p.State != want {
		t.Fatal("negative loss was not closed", p.State)
	}
	return f, p, d
}
func epochCloseCount(t *testing.T, f *cancelPGFixture, table string) int {
	t.Helper()
	var n int
	if e := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM `+table).Scan(&n); e != nil {
		t.Fatal("fixture row count", e)
	}
	return n
}
func TestWGEpochClosurePGNegativeProofKeepsCountersAndClaims(t *testing.T) {
	for _, retire := range []bool{false, true} {
		name := "disabled"
		if retire {
			name = "retired"
		}
		t.Run(name, func(t *testing.T) {
			f, p, d := epochClosedPG(t, retire)
			if epochCloseCount(t, f, "wireguard_epoch_closures") != 1 || epochCloseCount(t, f, "accounting_lifetimes") != 1 || epochCloseCount(t, f, "wireguard_cancellations") != 0 || epochCloseCount(t, f, "wireguard_operations") != 2 || epochCloseCount(t, f, "sync_commands") != 2 {
				t.Fatal("negative closure fabricated protocol work")
			}
			var terminal bool
			var seq, up, down int64
			if e := f.pool.QueryRow(f.ctx, `SELECT terminal,sequence,upload_bytes,download_bytes FROM accounting_lifetimes WHERE lifetime=$1`, f.intent.CommandID).Scan(&terminal, &seq, &up, &down); e != nil || terminal || seq != 2 || up != 10 || down != 20 {
				t.Fatal("unknown tail became terminal/reset", e)
			}
			claims := epochCloseCount(t, f, "wireguard_key_claims")
			if retire && claims != 0 || !retire && claims != 1 {
				t.Fatal("incorrect key claim release")
			}
			id := EpochClosureIdentity(d, retire)
			e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				return f.store.VerifyNativeEpochClosureTx(f.ctx, tx, testNode, p.ResourceID, id)
			})
			if e != nil {
				t.Fatal("real negative closure proof", e)
			}
			e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				_, e := f.store.CloseNativeEpochTx(f.ctx, tx, testNode, p.ResourceID, id, p.Generation, p.Revision, retire)
				return e
			})
			if e != nil || epochCloseCount(t, f, "wireguard_epoch_closures") != 1 {
				t.Fatal("exact negative retry", e)
			}
		})
	}
}
func TestWGEpochClosurePGResumeSameIdentityAndHistoricalClose(t *testing.T) {
	f, old, d := epochClosedPG(t, false)
	intent := wgResumeIntent(t, f.store, f.ctx, old, f.intent, f.box, cancelOperation(17001))
	var fresh WGPlacement
	var accepted wgpolicy.Snapshot
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, e := tx.Exec(f.ctx, `UPDATE user_accounts SET active=true WHERE resource_id=$1`, cancelUserResource); e != nil {
			return e
		}
		spec := policyTemplate()
		spec.SpeedKbps = func() *int64 { v := int64(777); return &v }()
		policy, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: old.ResourceID, Generation: intent.Generation, Lifetime: intent.CommandID, MeterEpoch: old.Policy.Spec().MeterEpoch, Revision: old.Policy.Spec().Revision + 1}, spec)
		if e != nil {
			return e
		}
		accepted = policy
		fresh, e = f.store.ResumeEpochPolicyTx(f.ctx, tx, intent, old.Generation, old.Revision, policy)
		return e
	})
	if e != nil {
		t.Fatal("explicit same-key epoch resume COMMIT", e)
	}
	if fresh.Generation != old.Generation+1 || fresh.PublicKey != old.PublicKey || fresh.AddressIPv4 != old.AddressIPv4 || fresh.CredentialRevision != old.CredentialRevision || fresh.PSKRef.ID != old.PSKRef.ID || fresh.PSKRef.Version != old.PSKRef.Version+1 || fresh.PrivateRef.Version != old.PrivateRef.Version+1 || fresh.Policy.Spec().MeterEpoch != old.Policy.Spec().MeterEpoch || fresh.Policy.Spec().KnownSpentUpload != 10 || fresh.Policy.Spec().KnownSpentDownload != 20 || *fresh.Policy.Spec().SpeedKbps != 777 {
		t.Fatal("reenable lost immutable identity/current policy")
	}
	if epochCloseCount(t, f, "accounting_lifetimes") != 2 || epochCloseCount(t, f, "protocol_secrets") != 4 {
		t.Fatal("fresh lifetime/material missing")
	}
	wgComplete(t, f.store, f.pool, f.ctx, wgClaimOne(t, f.pool, f.ctx, testNode))
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := f.store.ResumeEpochPolicyTx(f.ctx, tx, intent, old.Generation, old.Revision, accepted)
		return e
	})
	if e != nil {
		t.Fatal("exact resume replay", e)
	}
	foreign := intent
	foreign.CommandID = cancelOperation(17019)
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := f.store.ResumeEpochPolicyTx(f.ctx, tx, foreign, old.Generation, old.Revision, accepted)
		return e
	})
	if !errors.Is(e, ErrWGConflict) {
		t.Fatal("accepted loss replay adopted different desired command", e)
	}
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		return f.store.VerifyNativeEpochClosureTx(f.ctx, tx, testNode, old.ResourceID, EpochClosureIdentity(d, false))
	})
	if e != nil {
		t.Fatal("historical close proof invalid after later generation", e)
	}
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := f.store.CloseNativeEpochTx(f.ctx, tx, testNode, old.ResourceID, EpochClosureIdentity(d, false), old.Generation, old.Revision, false)
		return e
	})
	if e != nil {
		t.Fatal("old close receipt retry mutated/rejected", e)
	}
	current, e := f.store.Get(f.ctx, testNode, old.ResourceID)
	if e != nil || current.Generation != fresh.Generation || current.State != "active" {
		t.Fatal("old close retry regressed current head", e)
	}
}
func TestWGEpochClosurePGGuardsAndRollback(t *testing.T) {
	for _, mode := range []string{"positive-desired", "missing-loss", "retire-assigned-disabled", "wrong-generation", "wrong-revision", "id-collision", "closure-immutable", "unproved-state", "retired-terminal", "compose-resume"} {
		t.Run(mode, func(t *testing.T) {
			f, p, fact := epochPG(t, policyTemplate())
			var d [32]byte
			var e error
			if mode != "missing-loss" {
				d, e = epochRecord(t, f, fact)
				if e != nil {
					t.Fatal("loss", e)
				}
			}
			if mode == "closure-immutable" || mode == "retired-terminal" {
				_, e = f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=false,deleted=$2 WHERE resource_id=$1`, cancelUserResource, mode == "retired-terminal")
				if e != nil {
					t.Fatal("negative fixture", e)
				}
				e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					_, e := f.store.CloseNativeEpochTx(f.ctx, tx, testNode, p.ResourceID, cancelOperation(17002), p.Generation, p.Revision, mode == "retired-terminal")
					return e
				})
				if e != nil {
					t.Fatal("close fixture", e)
				}
			}
			var resumeIntent WGProvision
			if mode == "compose-resume" {
				resumeIntent = wgResumeIntent(t, f.store, f.ctx, p, f.intent, f.box, cancelOperation(17004))
			}
			tx, e := f.pool.Begin(f.ctx)
			if e != nil {
				t.Fatal("tx", e)
			}
			defer tx.Rollback(context.Background())
			switch mode {
			case "closure-immutable":
				_, e = tx.Exec(f.ctx, `DELETE FROM wireguard_epoch_closures`)
			case "retired-terminal":
				_, e = tx.Exec(f.ctx, `UPDATE wireguard_placements SET state='active' WHERE node_id=$1 AND resource_id=$2`, testNode, p.ResourceID)
			case "unproved-state":
				_, e = tx.Exec(f.ctx, `UPDATE wireguard_placements SET state='epoch_disabled' WHERE node_id=$1 AND resource_id=$2`, testNode, p.ResourceID)
			default:
				if mode != "positive-desired" {
					_, e = tx.Exec(f.ctx, `UPDATE user_accounts SET active=false WHERE resource_id=$1`, cancelUserResource)
					if e != nil {
						t.Fatal("negative desired", e)
					}
				}
				gen, rev, id := p.Generation, p.Revision, cancelOperation(17003)
				if mode == "wrong-generation" {
					gen++
				}
				if mode == "wrong-revision" {
					rev++
				}
				if mode == "id-collision" {
					id = p.Command.ID
				}
				_, e = f.store.CloseNativeEpochTx(f.ctx, tx, testNode, p.ResourceID, id, gen, rev, mode == "retire-assigned-disabled")
				if mode == "compose-resume" && e == nil {
					intent := resumeIntent
					_, e = tx.Exec(f.ctx, `UPDATE user_accounts SET active=true WHERE resource_id=$1`, cancelUserResource)
					if e == nil {
						sp := p.Policy.Spec()
						sp.Generation++
						sp.Revision++
						sp.Lifetime = intent.CommandID
						sp.KnownSpentUpload = 10
						sp.KnownSpentDownload = 20
						pol, pe := wgpolicy.New(sp)
						if pe != nil {
							t.Fatal("policy", pe)
						}
						_, e = f.store.ResumeEpochPolicyTx(f.ctx, tx, intent, p.Generation, p.Revision, pol)
					}
				}
			}
			if mode == "compose-resume" && e != nil {
				t.Fatal("composition must reach provisional success before deferred COMMIT rejection", e)
			}
			if e == nil {
				e = tx.Commit(f.ctx)
			} else {
				_ = tx.Rollback(f.ctx)
			}
			if e == nil {
				t.Fatal("invalid closure/transaction composition accepted")
			}
			if mode == "compose-resume" {
				if epochCloseCount(t, f, "wireguard_epoch_closures") != 0 || epochCloseCount(t, f, "wireguard_native_epoch_recoveries") != 0 || epochCloseCount(t, f, "protocol_secrets") != 2 || epochCloseCount(t, f, "accounting_lifetimes") != 1 {
					t.Fatal("rejected composed COMMIT left partial data")
				}
			}
			_ = d
		})
	}
}
func TestWGEpochClosurePGRetireAfterDisableReleasesAddress(t *testing.T) {
	f, p, d := epochClosedPG(t, false)
	e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, e := tx.Exec(f.ctx, `UPDATE user_accounts SET deleted=true WHERE resource_id=$1`, cancelUserResource)
		if e != nil {
			return e
		}
		_, e = f.store.CloseNativeEpochTx(f.ctx, tx, testNode, p.ResourceID, cancelOperation(17010), p.Generation, p.Revision, true)
		return e
	})
	if e != nil {
		t.Fatal("retire closed disabled peer", e)
	}
	if epochCloseCount(t, f, "wireguard_epoch_closures") != 2 || epochCloseCount(t, f, "wireguard_key_claims") != 0 {
		t.Fatal("retirement did not release claims")
	}
	e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		v, e := f.store.GetInterfaceTx(f.ctx, tx, testNode, p.InterfaceID)
		if e != nil {
			return e
		}
		a, e := freeWGAddress(f.ctx, tx, v)
		if e == nil && a != p.AddressIPv4 {
			return errors.New("retired address still reserved")
		}
		return e
	})
	if e != nil {
		t.Fatal("retired address allocation", e)
	}
	_ = d
}
func TestWGEpochClosurePGPendingRemoveAndKnownContinuity(t *testing.T) {
	for _, mode := range []string{"pending-remove", "finite-quota", "unknown-first"} {
		t.Run(mode, func(t *testing.T) {
			spec := policyTemplate()
			if mode == "finite-quota" {
				q := int64(999)
				spec.VolumeBytes = &q
			}
			if mode == "unknown-first" {
				spec.ExpiryMode = "first_connection"
				spec.FirstObservedDays = 1
			}
			f, p, fact := epochPG(t, spec)
			if mode == "pending-remove" {
				e := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					_, e := f.store.RemoveVersionTx(f.ctx, tx, testNode, p.ResourceID, cancelOperation(17011), p.Generation, p.Revision)
					return e
				})
				if e != nil {
					t.Fatal("remove", e)
				}
			}
			_, e := f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=false WHERE resource_id=$1`, cancelUserResource)
			if e != nil {
				t.Fatal("negative desired", e)
			}
			_, e = epochRecord(t, f, fact)
			if e != nil {
				t.Fatal("negative record", e)
			}
			current, e := f.store.Get(f.ctx, testNode, p.ResourceID)
			if e != nil || current.State != "epoch_disabled" {
				t.Fatal("negative remove loss was not closed", e)
			}
			var terminal bool
			_ = f.pool.QueryRow(f.ctx, `SELECT terminal FROM accounting_lifetimes WHERE lifetime=$1`, f.intent.CommandID).Scan(&terminal)
			if terminal {
				t.Fatal("forged terminal")
			}
			if mode == "pending-remove" {
				intent := wgResumeIntent(t, f.store, f.ctx, current, f.intent, f.box, cancelOperation(17013))
				e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					if _, e := tx.Exec(f.ctx, `UPDATE user_accounts SET active=true WHERE resource_id=$1`, cancelUserResource); e != nil {
						return e
					}
					pol, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: current.ResourceID, Generation: intent.Generation, Lifetime: intent.CommandID, MeterEpoch: current.Policy.Spec().MeterEpoch, Revision: current.Policy.Spec().Revision + 1}, policyTemplate())
					if e != nil {
						return e
					}
					_, e = f.store.ResumeEpochPolicyTx(f.ctx, tx, intent, current.Generation, current.Revision, pol)
					return e
				})
				if e != nil {
					t.Fatal("explicit reenable after lost pending-remove", e)
				}
			}
			if mode != "pending-remove" {
				intent := wgResumeIntent(t, f.store, f.ctx, current, f.intent, f.box, cancelOperation(17012))
				e = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					_, e := tx.Exec(f.ctx, `UPDATE user_accounts SET active=true WHERE resource_id=$1`, cancelUserResource)
					if e != nil {
						return e
					}

					sp := current.Policy.Spec()
					pol, e := f.store.BuildPolicyTx(f.ctx, tx, WGPolicyBinding{UserID: cancelUserResource, NodeID: testNode, ResourceID: current.ResourceID, Generation: intent.Generation, Lifetime: intent.CommandID, MeterEpoch: sp.MeterEpoch, Revision: sp.Revision + 1}, sp)
					if e != nil {
						return e
					}
					known := pol.Spec()
					if known.KnownSpentUpload != 10 || known.KnownSpentDownload != 20 || known.FirstObservedUnix != sp.FirstObservedUnix || known.DeadlineUnix != sp.DeadlineUnix {
						t.Fatal("reenable fixture reset known floors/first/deadline")
					}
					_, e = f.store.ResumeEpochPolicyTx(f.ctx, tx, intent, current.Generation, current.Revision, pol)
					return e
				})
				if e != nil {
					t.Fatal("explicit desired reenable of known-history policy rejected", e)
				}
			}
		})
	}
}

func TestWGEpochClosurePGConcurrentExactAndConflictingOperations(t *testing.T) {
	for _, same := range []bool{true, false} {
		name := "different-operation"
		if same {
			name = "exact-retry"
		}
		t.Run(name, func(t *testing.T) {
			f, p, fact := epochPG(t, policyTemplate())
			if _, e := epochRecord(t, f, fact); e != nil {
				t.Fatal("loss", e)
			}
			if _, e := f.pool.Exec(f.ctx, `UPDATE user_accounts SET active=false WHERE resource_id=$1`, cancelUserResource); e != nil {
				t.Fatal("negative desired", e)
			}
			var g sync.WaitGroup
			errs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				g.Add(1)
				go func(i int) {
					defer g.Done()
					id := cancelOperation(17031)
					if !same && i == 1 {
						id = cancelOperation(17032)
					}
					errs <- pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
						_, e := f.store.CloseNativeEpochTx(f.ctx, tx, testNode, p.ResourceID, id, p.Generation, p.Revision, false)
						return e
					})
				}(i)
			}
			g.Wait()
			close(errs)
			success, failed := 0, 0
			for e := range errs {
				if e == nil {
					success++
				} else {
					failed++
				}
			}
			if same && success != 2 || !same && (success != 1 || failed != 1) || epochCloseCount(t, f, "wireguard_epoch_closures") != 1 {
				t.Fatal("concurrent closure broke exact/CAS semantics", success, failed)
			}
		})
	}
}
