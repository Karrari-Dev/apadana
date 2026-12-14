package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const cancelUserResource = "99999999-7777-4777-8777-999999999999"

type cancelPGFixture struct {
	ctx       context.Context
	pool      *pgxpool.Pool
	store     *WireGuardStore
	intent    WGProvision
	box       *secretbox.Box
	placement WGPlacement
}

func cancelPGSetup(t *testing.T) *cancelPGFixture {
	return cancelPGSetupMode(t, true, true)
}

func cancelPGSetupMode(t *testing.T, withBinding, withBaseline bool) *cancelPGFixture {
	t.Helper()
	s, pool, ctx := wgDatabase(t)
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal("synthetic cancellation identity store unavailable")
	}

	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	admin, err := ids.Setup(ctx, "CancelFixtureAdmin", phc, [32]byte{31, 17}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal("synthetic cancellation identity setup failed")
	}
	us, err := users.NewStore(pool)
	if err != nil {
		t.Fatal("synthetic cancellation user store unavailable")
	}
	p := wgProvision(t, 701)
	keys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal("synthetic cancellation material unavailable")
	}
	defer keys.Clear()
	p.PublicKey = keys.PublicKey
	box, err := secretbox.New(map[string][32]byte{secretKeyID: {17, 34, 91}}, secretKeyID)
	if err != nil {
		t.Fatal("synthetic cancellation keyring unavailable")
	}
	p.PSKEnvelope, err = box.Seal(p.PSKBinding, keys.PresharedKey)
	if err != nil {
		t.Fatal("synthetic cancellation PSK seal failed")
	}
	p.PrivateEnvelope, err = box.Seal(p.PrivateBinding, keys.PrivateKey)
	if err != nil {
		t.Fatal("synthetic cancellation private seal failed")
	}
	var placed WGPlacement
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := us.RegisterLocationTx(ctx, tx, users.Location{ID: 1, NodeID: testNode, Name: "Synthetic Main", Main: true}); err != nil {
			return err
		}
		if _, err := us.CreateTx(ctx, tx, users.Intent{ResourceID: cancelUserResource, Username: "CancelFixtureUser", OwnerID: admin.ID, Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []string{testNode}}); err != nil {
			return err
		}
		var err error
		placed, err = s.ProvisionTx(ctx, tx, p)
		if err != nil {
			return err
		}
		if withBinding {
			if _, err = tx.Exec(ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, cancelUserResource, testNode, p.ResourceID); err != nil {
				return err
			}
		}
		if withBaseline {
			_, err = NewAccountingStore(pool).RegisterLifetimeBatchTx(ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: p.CommandID, NodeID: testNode, UserID: cancelUserResource, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: p.CommandID, Sequence: 1}}})
		}
		return err
	})
	if err != nil {
		t.Fatal("synthetic cancellation create transaction failed")
	}
	return &cancelPGFixture{ctx, pool, s, p, box, placed}
}

func TestWGNeverDispatchedPGRequiresTrustedLinks(t *testing.T) {
	for _, tc := range []struct {
		name              string
		binding, baseline bool
	}{{"missing_binding", false, true}, {"missing_baseline", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := cancelPGSetupMode(t, tc.binding, tc.baseline)
			before := f.snapshot(t)
			err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(20), 1, 1, true)
				return err
			})
			if err == nil || !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("missing trusted registration was inferred from local absence")
			}
		})
	}
}

func TestWGNeverDispatchedPGBareProofCannotCommit(t *testing.T) {
	f := cancelPGSetup(t)
	before := f.snapshot(t)
	in := wgCancelInput{cancelOperation(21), testNode, f.intent.ResourceID, 1, 1, true}
	raw, sum, err := encodeWGCancel(in)
	if err != nil {
		t.Fatal("cannot encode synthetic cancellation control")
	}
	decoded, err := wireguard.DecodePeerCommand(f.placement.Command)
	if err != nil {
		t.Fatal("cannot decode real initial provision command")
	}
	err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO wireguard_cancellations(operation_id,node_id,resource_id,user_id,ensure_id,lifetime,ensure_digest,generation,revision,retire,input_json,input_digest) VALUES($1,$2,$3,$4,$5::uuid,$5::uuid::text,$6,1,1,true,$7,$8)`, in.OperationID, testNode, f.intent.ResourceID, cancelUserResource, f.intent.CommandID, decoded.Digest[:], raw, sum[:])
		return err
	})
	if err == nil || !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("bare cancellation proof committed without closing queue/counter/placement")
	}
}

func TestWGNeverDispatchedPGRejectsDirtySyncResource(t *testing.T) {
	f := cancelPGSetup(t)
	if _, err := f.pool.Exec(f.ctx, `UPDATE sync_resources SET command_id=$1 WHERE node_id=$2 AND resource_id=$3`, cancelOperation(22), testNode, f.intent.ResourceID); err != nil {
		t.Fatal("cannot prepare mismatched current-resource fixture")
	}
	before := f.snapshot(t)
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(23), 1, 1, false)
		return err
	})
	if err == nil || !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("dirty current resource was cancelled as initial ensure")
	}
}

func cancelOperation(n int) string { return fmt.Sprintf("77777777-7777-4777-8777-%012d", n) }
func (f *cancelPGFixture) cancel(t *testing.T, id string, retire bool) WGPlacement {
	t.Helper()
	var p WGPlacement
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var err error
		p, err = f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, id, 1, 1, retire)
		return err
	})
	if err != nil {
		t.Fatal("proven never-dispatched cancellation failed")
	}
	return p
}
func (f *cancelPGFixture) snapshot(t *testing.T) []byte {
	t.Helper()
	var out []byte
	for _, table := range []string{"wireguard_placements", "wireguard_cancellations", "wireguard_operations", "wireguard_key_claims", "sync_resources", "sync_commands", "accounting_lifetimes", "accounting_user_totals", "accounting_protocol_totals", "protocol_secrets", "user_wireguard_bindings"} {
		var raw []byte
		if err := f.pool.QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]'::jsonb) FROM `+table+` x`).Scan(&raw); err != nil {
			t.Fatal("cannot snapshot isolated cancellation fixture")
		}
		out = append(out, raw...)
	}
	return out
}
func (f *cancelPGFixture) verify(t *testing.T, id string) {
	t.Helper()
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		return f.store.VerifyNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, id)
	}); err != nil {
		t.Fatal("immutable never-dispatched history failed verification")
	}
}
func (f *cancelPGFixture) requireClosed(t *testing.T) {
	t.Helper()
	var valid bool
	err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands c JOIN accounting_lifetimes a ON a.lifetime=c.id::text WHERE c.id=$1 AND c.state='superseded' AND c.attempts=0 AND c.lease_token IS NULL AND c.lease_until IS NULL AND c.completed_lease_token IS NULL AND c.finished_at IS NOT NULL AND c.error_code IS NULL AND a.node_id=$2 AND a.user_id=$3 AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal AND a.sequence=2 AND a.upload_bytes=0 AND a.download_bytes=0 AND a.terminal)`, f.intent.CommandID, testNode, cancelUserResource).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("cancelled epoch is not exact terminal zero without native ACK")
	}
	for _, table := range []string{"accounting_user_totals", "accounting_protocol_totals"} {
		if err := f.pool.QueryRow(f.ctx, `SELECT bool_and(upload_bytes=0 AND download_bytes=0) FROM `+table+` WHERE user_id=$1`, cancelUserResource).Scan(&valid); err != nil || !valid {
			t.Fatal("central cancellation credited bytes")
		}
	}
}

func TestWGNeverDispatchedPGFreshCancellationAndReplay(t *testing.T) {
	for _, retire := range []bool{false, true} {
		t.Run(fmt.Sprintf("retire_%t", retire), func(t *testing.T) {
			f := cancelPGSetup(t)
			p := f.cancel(t, cancelOperation(1), retire)
			want := "cancelled_disabled"
			if retire {
				want = "cancelled_retired"
			}
			if p.State != want || p.Generation != 1 || p.Revision != 1 || p.Command.ID != f.intent.CommandID || p.Command.Operation != "ensure" {
				t.Fatal("cancellation fabricated an applied remove or changed original identity")
			}
			f.requireClosed(t)
			f.verify(t, cancelOperation(1))
			before := f.snapshot(t)
			again := f.cancel(t, cancelOperation(1), retire)
			if again.State != want || !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("exact cancellation replay mutated SQL state")
			}
			claimed, err := NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute)
			if err != nil || len(claimed) != 0 {
				t.Fatal("cancelled initial ensure remained deliverable")
			}
			wgCounts(t, f.pool, f.ctx, 1, 2, 1)
		})
	}
}

func TestWGNeverDispatchedPGRejectsCommandMarkers(t *testing.T) {
	for name, edit := range map[string]string{
		"attempted_queued": `attempts=1`,
		"leased":           `state='leased',attempts=1,lease_token='11111111-3333-4333-8333-111111111111',lease_until=clock_timestamp()+interval '1 minute'`,
		"expired_lease":    `state='leased',attempts=1,lease_token='11111111-3333-4333-8333-111111111111',lease_until=clock_timestamp()-interval '1 minute'`,
		"orphan_expiry":    `lease_until=clock_timestamp()-interval '1 minute'`,
		"orphan_token":     `lease_token='11111111-3333-4333-8333-111111111111'`,
		"completed_marker": `completed_lease_token='11111111-3333-4333-8333-111111111111'`,
		"finished_marker":  `finished_at=clock_timestamp()`,
		"error_marker":     `error_code='synthetic_retry'`,
	} {
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			if _, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET `+edit+` WHERE id=$1`, f.intent.CommandID); err != nil {
				t.Fatal("cannot inject bounded negative command marker fixture")
			}
			before := f.snapshot(t)
			err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(2), 1, 1, false)
				return err
			})
			if err == nil || !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("attempted/leased/error-marked ensure was closed as unused")
			}
		})
	}
}

func TestWGNeverDispatchedPGRejectsCounterProgress(t *testing.T) {
	for name, edit := range map[string]string{
		"baseline_up": `baseline_upload_bytes=1,upload_bytes=1`, "baseline_down": `baseline_download_bytes=1,download_bytes=1`,
		"baseline_sequence": `baseline_sequence=2,sequence=2`, "baseline_terminal": `baseline_terminal=true,terminal=true`,
		"progress_sequence": `sequence=2`, "upload": `upload_bytes=1`, "download": `download_bytes=1`, "terminal": `terminal=true`,
		"wrong_node": `node_id='22222222-2222-4222-8222-222222222222'`, "wrong_user": `user_id='22222222-2222-4222-8222-222222222222'`, "wrong_protocol": `protocol='openvpn'`,
	} {
		t.Run(name, func(t *testing.T) {
			f := cancelPGSetup(t)
			if _, err := f.pool.Exec(f.ctx, `UPDATE accounting_lifetimes SET `+edit+` WHERE lifetime=$1`, f.intent.CommandID); err != nil {
				t.Fatal("cannot inject bounded negative counter fixture")
			}
			before := f.snapshot(t)
			err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(3), 1, 1, true)
				return err
			})
			if err == nil || !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("progressed or mismatched counter was reset to terminal zero")
			}
		})
	}
}

func TestWGNeverDispatchedPGRollbackRestoresClaimability(t *testing.T) {
	f := cancelPGSetup(t)
	before := f.snapshot(t)
	rollback := errors.New("synthetic caller rollback")
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(4), 1, 1, true); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) || !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("caller rollback did not restore cancellation/queue/counter/placement atomically")
	}
	claimed, err := NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].ID != f.intent.CommandID || claimed[0].Attempts != 1 {
		t.Fatal("rolled back initial ensure is no longer claimable")
	}
}

func TestWGNeverDispatchedPGComposedTransitionsRejectCommitAndRollback(t *testing.T) {
	for _, next := range []string{"retire", "resume"} {
		t.Run(next, func(t *testing.T) {
			f := cancelPGSetup(t)

			var resume WGProvision
			if next == "resume" {
				resume = wgResumeIntent(t, f.store, f.ctx, f.placement, f.intent, f.box, cancelOperation(31))
			}
			before := f.snapshot(t)
			tx, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal("cannot open synthetic composition transaction")
			}
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = tx.Rollback(cleanup)
			}()
			if _, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(30), 1, 1, false); err != nil {
				t.Fatal("first cancellation did not return its provisional result")
			}
			if next == "retire" {
				if _, err := f.store.RemoveVersionTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(31), 1, 1); err != nil {
					t.Fatal("second retirement did not reach provisional composition boundary")
				}
			} else {
				if _, err := f.store.ResumeTx(f.ctx, tx, resume, 1, 1); err != nil {
					t.Fatal("second resume did not reach provisional composition boundary")
				}
				if _, err := NewAccountingStore(f.pool).RegisterLifetimeBatchTx(f.ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: resume.CommandID, NodeID: testNode, UserID: cancelUserResource, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: resume.CommandID, Sequence: 1}}}); err != nil {
					t.Fatal("cannot register synthetic provisional resume epoch")
				}
			}
			if err := tx.Commit(f.ctx); err == nil {
				t.Fatal("forbidden two-transition composition bypassed deferred final guard")
			}
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("failed composed COMMIT leaked command/counter/placement/proof/secret changes")
			}
			claimed, err := NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute)
			if err != nil || len(claimed) != 1 || claimed[0].ID != f.intent.CommandID || claimed[0].Attempts != 1 {
				t.Fatal("failed composed COMMIT did not restore original queued/open epoch")
			}
		})
	}
}

func TestWGNeverDispatchedPGMissingBindingTableErrorIsSanitized(t *testing.T) {
	f := cancelPGSetup(t)
	before := f.snapshot(t)
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE user_wireguard_bindings RENAME TO cancellation_hidden_bindings`); err != nil {
		t.Fatal("cannot prepare private missing-table fault fixture")
	}
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(32), 1, 1, true)
		return err
	})
	if err != ErrWGStorage || strings.Contains(err.Error(), "user_wireguard_bindings") || strings.Contains(err.Error(), "42P01") {
		t.Fatal("binding-query SQL detail escaped the cancellation storage boundary")
	}
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE cancellation_hidden_bindings RENAME TO user_wireguard_bindings`); err != nil {
		t.Fatal("cannot restore private missing-table fault fixture")
	}
	if !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("missing-table cancellation failure changed durable state")
	}
}

type cancelBindingContextTx struct {
	pgx.Tx
	cancel context.CancelFunc
}

func (tx cancelBindingContextTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "FROM user_wireguard_bindings") {
		tx.cancel()
		return nil, context.Canceled
	}
	return tx.Tx.Query(ctx, sql, args...)
}

func TestWGNeverDispatchedPGBindingReadPreservesCancellationContext(t *testing.T) {
	f := cancelPGSetup(t)
	before := f.snapshot(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal("cannot open private context-fault transaction")
	}
	_, err = f.store.CancelNeverDispatchedTx(ctx, cancelBindingContextTx{tx, cancel}, testNode, f.intent.ResourceID, cancelOperation(33), 1, 1, true)
	cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	if rollback := tx.Rollback(cleanup); rollback != nil {
		t.Fatal("cannot roll back private context-fault transaction")
	}
	if !errors.Is(err, context.Canceled) || !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("binding storage normalization lost cancellation context or changed state")
	}
}

func TestWGNeverDispatchedPGClaimRace(t *testing.T) {
	f := cancelPGSetup(t)
	start := make(chan struct{})
	var group sync.WaitGroup
	var cancelErr, claimErr error
	var deliveries []Delivery
	group.Add(2)
	go func() {
		defer group.Done()
		<-start
		cancelErr = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(5), 1, 1, true)
			return err
		})
	}()
	go func() {
		defer group.Done()
		<-start
		deliveries, claimErr = NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute)
	}()
	close(start)
	group.Wait()
	if claimErr != nil {
		t.Fatal("real claim/cancellation race failed queue operation")
	}
	if cancelErr == nil {
		if len(deliveries) != 0 {
			t.Fatal("cancellation and delivery both won")
		}
		f.requireClosed(t)
		f.verify(t, cancelOperation(5))
	} else {
		if !errors.Is(cancelErr, ErrWGConflict) || len(deliveries) != 1 || deliveries[0].Attempts != 1 {
			t.Fatal("claim did not exclude untouched cancellation")
		}
		var count int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM wireguard_cancellations`).Scan(&count); err != nil || count != 0 {
			t.Fatal("losing cancellation persisted false proof")
		}
	}
}

func TestWGNeverDispatchedPGCancelledResumePreservesMaterialAndHistory(t *testing.T) {
	f := cancelPGSetup(t)
	disabled := f.cancel(t, cancelOperation(6), false)
	resume := wgResumeIntent(t, f.store, f.ctx, disabled, f.intent, f.box, cancelOperation(7))
	var pending WGPlacement
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if err := f.store.currentWGApplied(f.ctx, tx, wgPlacementRow{WGPlacement: disabled}); err == nil {
			return errors.New("cancelled ensure was called natively applied")
		}
		var err error
		pending, err = f.store.ResumeTx(f.ctx, tx, resume, 1, 1)
		if err != nil {
			return err
		}
		_, err = NewAccountingStore(f.pool).RegisterLifetimeBatchTx(f.ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: resume.CommandID, NodeID: testNode, UserID: cancelUserResource, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: resume.CommandID, Sequence: 1}}})
		return err
	})
	if err != nil || pending.Generation != 2 || pending.Revision != 1 || pending.State != "pending" || pending.PublicKey != disabled.PublicKey || pending.AddressIPv4 != disabled.AddressIPv4 || pending.PSKRef.Version != 2 || pending.PrivateRef.Version != 2 {
		t.Fatal("cancelled-disabled resume failed preserved identity/new epoch")
	}
	oldPSK, err := f.box.Open(f.intent.PSKBinding, f.intent.PSKEnvelope)
	if err != nil {
		t.Fatal("old synthetic PSK unavailable")
	}
	defer clear(oldPSK[:])
	newPSK, err := f.box.Open(resume.PSKBinding, resume.PSKEnvelope)
	if err != nil {
		t.Fatal("resumed synthetic PSK unavailable")
	}
	defer clear(newPSK[:])
	oldPrivate, err := f.box.Open(f.intent.PrivateBinding, f.intent.PrivateEnvelope)
	if err != nil {
		t.Fatal("old synthetic private unavailable")
	}
	defer clear(oldPrivate[:])
	newPrivate, err := f.box.Open(resume.PrivateBinding, resume.PrivateEnvelope)
	if err != nil {
		t.Fatal("resumed synthetic private unavailable")
	}
	defer clear(newPrivate[:])
	if oldPSK != newPSK || oldPrivate != newPrivate {
		t.Fatal("cancellation resume regenerated client credentials")
	}
	before := f.snapshot(t)
	current := f.cancel(t, cancelOperation(6), false)
	if current.Generation != 2 || current.Command.ID != resume.CommandID || !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("historical cancellation retry mutated later desired state")
	}
	f.verify(t, cancelOperation(6))
	f.requireClosed(t)
	claimed, err := NewQueue(f.pool).Claim(f.ctx, testNode, 2, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].ID != resume.CommandID || claimed[0].Generation != 2 {
		t.Fatal("resume did not publish only its new-generation ensure")
	}

}

func TestWGNeverDispatchedPGCancelledDisabledRetireAndReadd(t *testing.T) {
	f := cancelPGSetup(t)
	disabled := f.cancel(t, cancelOperation(8), false)
	var retired WGPlacement
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var err error
		retired, err = f.store.RemoveVersionTx(f.ctx, tx, testNode, f.intent.ResourceID, cancelOperation(9), 1, 1)
		return err
	})
	if err != nil || retired.State != "cancelled_retired" || retired.Command.ID != disabled.Command.ID {
		t.Fatal("cancelled disable retirement fabricated native removal")
	}
	var parent string
	if err := f.pool.QueryRow(f.ctx, `SELECT parent_operation_id::text FROM wireguard_cancellations WHERE operation_id=$1`, cancelOperation(9)).Scan(&parent); err != nil || parent != cancelOperation(8) {
		t.Fatal("retirement lost original cancellation provenance")
	}
	f.verify(t, cancelOperation(8))
	f.verify(t, cancelOperation(9))
	f.requireClosed(t)
	fresh := wgProvision(t, 702)
	var newPeer WGPlacement
	err = pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3`, cancelUserResource, testNode, f.intent.ResourceID); err != nil {
			return err
		}
		var err error
		newPeer, err = f.store.ProvisionTx(f.ctx, tx, fresh)
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, cancelUserResource, testNode, fresh.ResourceID)
		return err
	})
	if err != nil || newPeer.ResourceID == retired.ResourceID || newPeer.PublicKey == retired.PublicKey || newPeer.AddressIPv4 != retired.AddressIPv4 {
		t.Fatal("cancelled retirement did not release address for fresh resource identity")
	}
	f.verify(t, cancelOperation(8))
	f.verify(t, cancelOperation(9))
	before := f.snapshot(t)
	again := f.cancel(t, cancelOperation(9), true)
	if again.State != "cancelled_retired" || !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("historical retirement replay affected fresh re-added peer")
	}
}

func TestWGNeverDispatchedPGChangedRetryConflicts(t *testing.T) {
	f := cancelPGSetup(t)
	f.cancel(t, cancelOperation(10), false)
	for _, tc := range []struct {
		name, node, resource string
		gen, rev             int64
		retire               bool
	}{
		{"retire", testNode, f.intent.ResourceID, 1, 1, true}, {"node", otherNode, f.intent.ResourceID, 1, 1, false}, {"resource", testNode, otherNode, 1, 1, false}, {"generation", testNode, f.intent.ResourceID, 2, 1, false}, {"revision", testNode, f.intent.ResourceID, 1, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.snapshot(t)
			err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				_, err := f.store.CancelNeverDispatchedTx(f.ctx, tx, tc.node, tc.resource, cancelOperation(10), tc.gen, tc.rev, tc.retire)
				return err
			})
			if !errors.Is(err, ErrWGConflict) || !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("changed cancellation request bypassed immutable control/CAS")
			}
		})
	}
}

func TestWGNeverDispatchedPGSQLGuards(t *testing.T) {
	f := cancelPGSetup(t)
	f.cancel(t, cancelOperation(11), true)
	for name, query := range map[string]string{
		"history_update": `UPDATE wireguard_cancellations SET retire=false`, "history_delete": `DELETE FROM wireguard_cancellations`,
		"requeue": `UPDATE sync_commands SET state='queued',finished_at=NULL`, "fake_apply": `UPDATE sync_commands SET state='applied',completed_lease_token='11111111-3333-4333-8333-111111111111'`,
		"counter_reset": `UPDATE accounting_lifetimes SET sequence=1,terminal=false`, "counter_progress": `UPDATE accounting_lifetimes SET sequence=3,upload_bytes=1`, "counter_delete": `DELETE FROM accounting_lifetimes`,
		"resurrection": `UPDATE wireguard_placements SET state='active'`,
	} {
		t.Run(name, func(t *testing.T) {
			before := f.snapshot(t)
			if _, err := f.pool.Exec(f.ctx, query); err == nil {
				t.Fatal("SQL guard permitted cancellation proof/epoch resurrection")
			}
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("rejected cancellation SQL mutation changed state")
			}
		})
	}
}

func TestWGNeverDispatchedPGCommandGuardJSONEquality(t *testing.T) {
	f := cancelPGSetup(t)
	f.cancel(t, cancelOperation(12), false)
	t.Run("same_payload_noop", func(t *testing.T) {
		before := f.snapshot(t)
		tag, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET payload=payload WHERE id=$1`, f.intent.CommandID)
		if err != nil || tag.RowsAffected() != 1 || !bytes.Equal(before, f.snapshot(t)) {
			t.Fatal("equal json payload update failed or changed cancelled command state")
		}
		f.requireClosed(t)
		f.verify(t, cancelOperation(12))
	})
	for name, edit := range map[string]string{
		"payload":  `payload=jsonb_set(payload::jsonb,'{credential_revision}','2'::jsonb)::json`,
		"digest":   `digest=decode(repeat('01',32),'hex')`,
		"attempts": `attempts=1`,
	} {
		t.Run(name, func(t *testing.T) {
			before := f.snapshot(t)
			_, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET `+edit+` WHERE id=$1`, f.intent.CommandID)
			var server *pgconn.PgError
			if !errors.As(err, &server) || server.Code != "23514" || server.Message != "wireguard cancelled command cannot be delivered or applied" {
				t.Fatal("cancelled command mutation did not hit the exact immutable guard")
			}
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("rejected cancelled command mutation changed durable state")
			}
			f.requireClosed(t)
			f.verify(t, cancelOperation(12))
		})
	}

	for name, expression := range map[string]string{
		"equivalent_duplicate_key": `('{"kind":' || (payload->'kind')::text || ',' || substr(payload::text,2))::json`,
		"whitespace_reordered":     `jsonb_pretty(payload::jsonb)::json`,
	} {
		t.Run(name, func(t *testing.T) {
			before := f.snapshot(t)
			var equivalentButDifferent bool
			if err := f.pool.QueryRow(f.ctx, `SELECT (`+expression+`)::jsonb=payload::jsonb AND (`+expression+`)::text<>payload::text FROM sync_commands WHERE id=$1`, f.intent.CommandID).Scan(&equivalentButDifferent); err != nil || !equivalentButDifferent {
				t.Fatal("raw payload rewrite fixture must be JSONB-equivalent and byte-distinct")
			}
			_, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET payload=`+expression+` WHERE id=$1`, f.intent.CommandID)
			var server *pgconn.PgError
			if !errors.As(err, &server) || server.Code != "23514" || server.Message != "wireguard cancelled command cannot be delivered or applied" {
				t.Fatal("JSONB-equivalent raw payload rewrite bypassed the exact immutable guard")
			}
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("rejected raw payload rewrite changed durable command/history state")
			}
			f.requireClosed(t)
			f.verify(t, cancelOperation(12))
		})
	}
}
