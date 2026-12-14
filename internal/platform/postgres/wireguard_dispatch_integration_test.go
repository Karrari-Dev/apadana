package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func dispatchRead(t *testing.T, f *cancelPGFixture, d Delivery) WGDispatchMaterial {
	t.Helper()
	var out WGDispatchMaterial
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var err error
		out, err = f.store.DispatchMaterialTx(f.ctx, tx, d)
		return err
	})
	if err != nil {
		t.Fatal("dispatch metadata unavailable", err)
	}
	return out
}

func dispatchRemoveCurrent(t *testing.T, f *cancelPGFixture, p WGPlacement, operation string) {
	t.Helper()
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := f.store.RemoveVersionTx(f.ctx, tx, p.NodeID, p.ResourceID, operation, p.Generation, p.Revision)
		return err
	}); err != nil {
		t.Fatal("current-generation removal fixture failed", err)
	}
}

func TestWGDispatchFreshEnsureAndReadOnlyRetry(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	before := f.snapshot(t)
	for range 2 {
		got := dispatchRead(t, f, d)
		if got.Lifetime != d.ID || got.UserID != cancelUserResource || got.NodeID != d.NodeID || got.ResourceID != d.ResourceID || got.Generation != 1 || got.PSKBinding != f.intent.PSKBinding || got.PSKEnvelope != f.intent.PSKEnvelope {
			t.Fatal("dispatch identity or immutable encrypted PSK mismatch")
		}
	}
	if string(before) != string(f.snapshot(t)) {
		t.Fatal("read-only dispatch metadata changed durable state")
	}
}

func TestWGDispatchInputBeforeDatabase(t *testing.T) {
	p := wgProvision(t, 911)
	v := WGPlacement{NodeID: p.NodeID, ResourceID: p.ResourceID, InterfaceID: p.InterfaceID, Generation: 1, Revision: 1, CredentialRevision: 1, PublicKey: p.PublicKey, AddressIPv4: netip.MustParsePrefix("10.77.0.2/32"), PSKRef: wireguard.SecretRef{ID: p.PSKBinding.SecretID, Version: 1}}
	c, err := wgCommand(v, p.CommandID, "ensure")
	if err != nil {
		t.Fatal("cannot prepare synthetic canonical command")
	}
	decoded, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		t.Fatal("cannot decode synthetic canonical command")
	}
	d := Delivery{Command: c, Digest: append([]byte(nil), decoded.Digest[:]...), LeaseToken: cancelOperation(901), LeaseUntil: time.Now().Add(time.Minute), Attempts: 1}
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	for _, tc := range []struct {
		name string
		edit func(*Delivery)
	}{
		{"zero-command", func(d *Delivery) { d.Command = Command{} }},
		{"invalid-lease", func(d *Delivery) { d.LeaseToken = "" }},
		{"zero-lease", func(d *Delivery) { d.LeaseToken = "00000000-0000-0000-0000-000000000000" }},
		{"missing-time", func(d *Delivery) { d.LeaseUntil = time.Time{} }},
		{"time-out-of-range", func(d *Delivery) { d.LeaseUntil = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"attempts", func(d *Delivery) { d.Attempts = 0 }},
		{"digest-short", func(d *Delivery) { d.Digest = d.Digest[:31] }},
		{"digest-mismatch", func(d *Delivery) { d.Digest[0] ^= 1 }},
		{"noncanonical-payload", func(d *Delivery) { d.Payload = append([]byte("\n"), d.Payload...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := d
			bad.Digest = append([]byte(nil), d.Digest...)
			bad.Payload = append([]byte(nil), d.Payload...)
			tc.edit(&bad)
			out, err := s.DispatchMaterialTx(context.Background(), forbiddenSecretTx{}, bad)
			if err != ErrWGInvalid || out != (WGDispatchMaterial{}) {
				t.Fatal("invalid dispatch reached database or returned metadata")
			}
		})
	}
	for _, name := range []string{"nil-store", "nil-context", "nil-tx", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store, tx := s, pgx.Tx(forbiddenSecretTx{})
			var want error = ErrWGInvalid
			switch name {
			case "nil-store":
				store = nil
			case "nil-context":
				ctx = nil
			case "nil-tx":
				tx = nil
			case "cancelled":
				cancel()
				want = context.Canceled
			}
			out, err := store.DispatchMaterialTx(ctx, tx, d)
			if !errors.Is(err, want) || out != (WGDispatchMaterial{}) {
				t.Fatal("invalid lifecycle input did not fail closed")
			}
		})
	}
}

func dispatchError(t *testing.T, f *cancelPGFixture, d Delivery, want error) {
	t.Helper()
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		out, err := f.store.DispatchMaterialTx(f.ctx, tx, d)
		if out != (WGDispatchMaterial{}) {
			t.Fatal("failed lookup returned dispatch material")
		}
		return err
	})
	if !errors.Is(err, want) {
		t.Fatal("dispatch did not return expected fixed error", err)
	}
}

func dispatchRegister(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx, lifetime, peerUser string) error {
	_, err := NewAccountingStore(pool).RegisterLifetimeBatchTx(ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: lifetime, NodeID: testNode, UserID: peerUser, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: lifetime, Sequence: 1}}})
	return err
}

func TestWGDispatchOriginalBaselineAfterCounterProgress(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	if _, err := NewAccountingStore(f.pool).IngestBatch(f.ctx, testNode, []accounting.Sample{{Lifetime: d.ID, Sequence: 2, UploadBytes: 73, DownloadBytes: 191, Terminal: true}}); err != nil {
		t.Fatal("synthetic cumulative accounting fixture failed")
	}
	if got := dispatchRead(t, f, d); got.Lifetime != d.ID {
		t.Fatal("counter progress replaced original registration proof")
	}
}

func TestWGDispatchSuspendResumeAndGenerationLifetime(t *testing.T) {
	f := cancelPGSetup(t)
	d0 := wgClaimOne(t, f.pool, f.ctx, testNode)
	active := wgComplete(t, f.store, f.pool, f.ctx, d0)
	_ = wgSuspend(t, f.store, f.pool, f.ctx, active, cancelOperation(911))
	d1 := wgClaimOne(t, f.pool, f.ctx, testNode)
	m := dispatchRead(t, f, d1)
	if m.Lifetime != d0.ID || m.PSKBinding != (secretbox.Binding{}) || m.PSKEnvelope != (secretbox.Envelope{}) {
		t.Fatal("suspend remove lost original lifetime or exposed encrypted secret")
	}
	disabled := wgComplete(t, f.store, f.pool, f.ctx, d1)
	next := wgResumeIntent(t, f.store, f.ctx, disabled, f.intent, f.box, cancelOperation(912))
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := f.store.ResumeTx(f.ctx, tx, next, disabled.Generation, disabled.Revision); err != nil {
			return err
		}
		return dispatchRegister(f.ctx, f.pool, tx, next.CommandID, cancelUserResource)
	})
	if err != nil {
		t.Fatal("synthetic resume transaction failed", err)
	}
	d2 := wgClaimOne(t, f.pool, f.ctx, testNode)
	m = dispatchRead(t, f, d2)
	if m.Generation != 2 || m.Lifetime != next.CommandID || m.Lifetime == d0.ID || m.PSKBinding != next.PSKBinding || m.PSKEnvelope != next.PSKEnvelope {
		t.Fatal("resume did not select immutable generation-two material")
	}
	dispatchError(t, f, d0, ErrLeaseLost)
	dispatchError(t, f, d1, ErrLeaseLost)
	active = wgComplete(t, f.store, f.pool, f.ctx, d2)
	dispatchRemoveCurrent(t, f, active, cancelOperation(913))
	d3 := wgClaimOne(t, f.pool, f.ctx, testNode)
	m = dispatchRead(t, f, d3)
	if m.Lifetime != d2.ID || m.Generation != 2 || m.UserID != cancelUserResource || m.PSKBinding != (secretbox.Binding{}) || m.PSKEnvelope != (secretbox.Envelope{}) {
		t.Fatal("generation-two remove fell back to provision or remove ID")
	}
}

func TestWGDispatchRekeyTwoPhaseExactLineage(t *testing.T) {
	f := cancelPGSetup(t)
	d0 := wgClaimOne(t, f.pool, f.ctx, testNode)
	active := wgComplete(t, f.store, f.pool, f.ctx, d0)
	next := wgRekeyIntent(t, active, f.intent, f.box, cancelOperation(921))
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := f.store.RekeyTx(f.ctx, tx, next, cancelOperation(922), active.Generation, active.Revision); err != nil {
			return err
		}
		return dispatchRegister(f.ctx, f.pool, tx, next.CommandID, cancelUserResource)
	})
	if err != nil {
		t.Fatal("synthetic rekey transaction failed", err)
	}
	d1 := wgClaimOne(t, f.pool, f.ctx, testNode)
	if d1.Operation != "remove" {
		t.Fatal("rekey published ensure before old remove proof")
	}
	m := dispatchRead(t, f, d1)
	if m.Lifetime != d0.ID || m.Generation != 1 || m.PSKBinding != (secretbox.Binding{}) || m.PSKEnvelope != (secretbox.Envelope{}) {
		t.Fatal("old rekey remove accounting identity changed")
	}
	if more, err := NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute); err != nil || len(more) != 0 {
		t.Fatal("future rekey ensure dispatched before old ACK")
	}
	_ = wgComplete(t, f.store, f.pool, f.ctx, d1)
	d2 := wgClaimOne(t, f.pool, f.ctx, testNode)
	m = dispatchRead(t, f, d2)
	if m.Lifetime != next.CommandID || m.Generation != 2 || m.PSKBinding != next.PSKBinding || m.PSKEnvelope != next.PSKEnvelope || m.UserID != cancelUserResource {
		t.Fatal("new rekey ensure has wrong lifetime, owner or encrypted identity")
	}
	dispatchError(t, f, d1, ErrLeaseLost)
	active = wgComplete(t, f.store, f.pool, f.ctx, d2)
	dispatchRemoveCurrent(t, f, active, cancelOperation(923))
	d3 := wgClaimOne(t, f.pool, f.ctx, testNode)
	if m = dispatchRead(t, f, d3); m.Lifetime != d2.ID || m.Generation != 2 || m.PSKBinding != (secretbox.Binding{}) {
		t.Fatal("new identity final remove lost immutable rekey lifetime")
	}
}

func TestWGDispatchReclaimedLeaseRetainsImmutableMaterial(t *testing.T) {
	f := cancelPGSetup(t)
	d1 := wgClaimOne(t, f.pool, f.ctx, testNode)
	want := dispatchRead(t, f, d1)

	if _, err := f.pool.Exec(f.ctx, `UPDATE sync_commands SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1`, d1.ID); err != nil {
		t.Fatal("cannot expire synthetic queue lease")
	}
	dispatchError(t, f, d1, ErrLeaseLost)
	d2 := wgClaimOne(t, f.pool, f.ctx, testNode)
	if d2.LeaseToken == d1.LeaseToken || d2.Attempts != d1.Attempts+1 {
		t.Fatal("real queue reclaim did not create a new lease")
	}
	if got := dispatchRead(t, f, d2); got != want {
		t.Fatal("new delivery lease changed immutable dispatch identity")
	}
	dispatchError(t, f, d1, ErrLeaseLost)
}

func TestWGDispatchLeaseAndCanonicalCommandFence(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	for _, tc := range []struct {
		name string
		edit func(*Delivery)
	}{
		{"unknown-command", func(d *Delivery) { d.ID = cancelOperation(931) }},
		{"foreign-node", func(d *Delivery) { d.NodeID = otherNode }},
		{"foreign-resource", func(d *Delivery) { d.ResourceID = command(932).ResourceID }},
		{"wrong-lease", func(d *Delivery) { d.LeaseToken = cancelOperation(933) }},
		{"wrong-expiry", func(d *Delivery) { d.LeaseUntil = d.LeaseUntil.Add(time.Second) }},
		{"wrong-attempt", func(d *Delivery) { d.Attempts++ }},
		{"altered-psk-reference", func(d *Delivery) {
			d.Payload = []byte(strings.Replace(string(d.Payload), f.intent.PSKBinding.SecretID, cancelOperation(934), 1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := d
			bad.Payload = append([]byte(nil), d.Payload...)
			bad.Digest = append([]byte(nil), d.Digest...)
			tc.edit(&bad)
			decoded, err := wireguard.DecodePeerCommand(bad.Command)
			if err != nil {
				t.Fatal("tamper fixture is not a valid alternate command")
			}
			bad.Command = decoded.Envelope
			bad.Digest = append([]byte(nil), decoded.Digest[:]...)
			before := f.snapshot(t)
			dispatchError(t, f, bad, ErrLeaseLost)
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("rejected dispatch changed durable state")
			}
		})
	}
}

func TestWGDispatchMissingTrustedRegistrationFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name              string
		binding, baseline bool
	}{{"missing-binding", false, true}, {"missing-baseline", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := cancelPGSetupMode(t, tc.binding, tc.baseline)
			d := wgClaimOne(t, f.pool, f.ctx, testNode)
			before := f.snapshot(t)
			dispatchError(t, f, d, ErrWGStorage)
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("lookup invented a missing user binding or baseline")
			}
		})
	}
}

func TestWGDispatchStoredLineageAndMaterialTamperFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"baseline", `UPDATE accounting_lifetimes SET baseline_upload_bytes=1,upload_bytes=1 WHERE lifetime=$1`},
		{"accounting-owner", `UPDATE accounting_lifetimes SET user_id='99999999-9999-4999-8999-999999999999' WHERE lifetime=$1`},
		{"accounting-protocol", `UPDATE accounting_lifetimes SET protocol='openvpn' WHERE lifetime=$1`},
		{"operation-input", `UPDATE wireguard_operations SET input_json=jsonb_set(input_json::jsonb,'{expected_revision}','17'::jsonb)::json WHERE id=$1`},
		{"secret-envelope", `UPDATE protocol_secrets SET ciphertext=decode(repeat('01',48),'hex') WHERE secret_id=(SELECT psk_secret_id FROM wireguard_placements WHERE provision_command_id=$1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cancelPGSetup(t)
			d := wgClaimOne(t, f.pool, f.ctx, testNode)

			if _, err := f.pool.Exec(f.ctx, tc.sql, d.ID); err != nil {
				t.Fatal("cannot prepare isolated corruption fixture")
			}
			before := f.snapshot(t)
			dispatchError(t, f, d, ErrWGStorage)
			if !bytes.Equal(before, f.snapshot(t)) {
				t.Fatal("corrupt lookup attempted repair or mutation")
			}
		})
	}
}

func TestWGDispatchStorageFaultIsSanitized(t *testing.T) {
	for _, table := range []string{"sync_commands", "wireguard_operations", "user_wireguard_bindings", "protocol_secrets", "accounting_lifetimes"} {
		t.Run(table, func(t *testing.T) {
			f := cancelPGSetup(t)
			d := wgClaimOne(t, f.pool, f.ctx, testNode)

			quoted := pgx.Identifier{table}.Sanitize()
			if _, err := f.pool.Exec(f.ctx, "ALTER TABLE "+quoted+" RENAME TO dispatch_hidden_fixture"); err != nil {
				t.Fatal("cannot prepare isolated storage fault")
			}
			defer func() {
				if _, err := f.pool.Exec(f.ctx, "ALTER TABLE dispatch_hidden_fixture RENAME TO "+quoted); err != nil {
					t.Error("cannot restore isolated storage fault")
				}
			}()
			err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error { _, err := f.store.DispatchMaterialTx(f.ctx, tx, d); return err })
			if err != ErrWGStorage || strings.Contains(err.Error(), table) || strings.Contains(err.Error(), "42P01") {
				t.Fatal("storage failure exposed SQL or was reclassified as absence")
			}
		})
	}
}

func TestWGDispatchCopiedOutputAndFormatting(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	want := dispatchRead(t, f, d)
	got := want
	got.PSKEnvelope.Ciphertext[0] ^= 1
	got.PSKBinding.Generation++
	if again := dispatchRead(t, f, d); again != want {
		t.Fatal("returned material aliases immutable stored history")
	}
	for _, value := range []any{want, &want} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if text := fmt.Sprintf(verb, value); text != "[REDACTED WGDispatchMaterial]" {
				t.Fatal("dispatch formatter exposed metadata")
			}
		}
		raw, err := json.Marshal(value)
		if err != nil || string(raw) != `"[REDACTED WGDispatchMaterial]"` {
			t.Fatal("implicit JSON exposed dispatch metadata")
		}
	}
}

func TestWGDispatchSupersededCurrentResourceFailsBeforeNative(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	v := f.placement
	v.Revision++
	newer, err := wgCommand(v, cancelOperation(941), "remove")
	if err != nil {
		t.Fatal("cannot construct synthetic newer desired command")
	}

	if _, err = NewQueue(f.pool).Publish(f.ctx, newer); err != nil {
		t.Fatal("cannot publish isolated newer queue desire")
	}
	dispatchError(t, f, d, ErrLeaseLost)
}

func TestWGDispatchNeverDispatchedCancellationIsNotWork(t *testing.T) {
	f := cancelPGSetup(t)
	_ = f.cancel(t, cancelOperation(942), false)
	var count int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM sync_commands WHERE state IN ('queued','leased')`).Scan(&count); err != nil || count != 0 {
		t.Fatal("central cancellation left dispatchable native work")
	}
	if work, err := NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute); err != nil || len(work) != 0 {
		t.Fatal("never-dispatched cancellation became a native command")
	}
}

func TestWGDispatchRetireReaddKeepsUserAndPeerHistoriesSeparate(t *testing.T) {
	f := cancelPGSetup(t)
	d0 := wgClaimOne(t, f.pool, f.ctx, testNode)
	active := wgComplete(t, f.store, f.pool, f.ctx, d0)
	_ = wgRemove(t, f.store, f.pool, f.ctx, active, cancelOperation(951))
	d1 := wgClaimOne(t, f.pool, f.ctx, testNode)
	_ = dispatchRead(t, f, d1)
	retired := wgComplete(t, f.store, f.pool, f.ctx, d1)
	fresh := wgProvision(t, 952)
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE node_id=$1 AND peer_resource_id=$2 AND is_current`, testNode, retired.ResourceID); err != nil {
			return err
		}
		if _, err := f.store.ProvisionTx(f.ctx, tx, fresh); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, cancelUserResource, testNode, fresh.ResourceID); err != nil {
			return err
		}
		return dispatchRegister(f.ctx, f.pool, tx, fresh.CommandID, cancelUserResource)
	})
	if err != nil {
		t.Fatal("cannot prepare synthetic re-add transaction", err)
	}
	d2 := wgClaimOne(t, f.pool, f.ctx, testNode)
	m := dispatchRead(t, f, d2)
	if m.UserID != cancelUserResource || m.ResourceID != fresh.ResourceID || m.ResourceID == retired.ResourceID || m.Lifetime != fresh.CommandID || m.Generation != 1 {
		t.Fatal("re-add mixed a prior peer or lifetime into the global user")
	}
	var retained bool
	if err := f.pool.QueryRow(f.ctx, `SELECT NOT EXISTS(SELECT 1 FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3) AND EXISTS(SELECT 1 FROM sync_commands WHERE node_id=$2 AND resource_id=$3) AND EXISTS(SELECT 1 FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$4 AND is_current)`, cancelUserResource, testNode, retired.ResourceID, fresh.ResourceID).Scan(&retained); err != nil || !retained {
		t.Fatal("replacement dropped the current peer or a command identity")
	}
	dispatchError(t, f, d1, ErrLeaseLost)
}

type dispatchFaultRow struct{ err error }

func (r dispatchFaultRow) Scan(...any) error { return r.err }

type dispatchCancelTx struct {
	pgx.Tx
	cancel context.CancelFunc
}

func (tx dispatchCancelTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "FROM user_wireguard_bindings") {
		tx.cancel()
		return dispatchFaultRow{context.Canceled}
	}
	return tx.Tx.QueryRow(ctx, sql, args...)
}

func TestWGDispatchContextDuringFinalBindingReadReturnsZero(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	before := f.snapshot(t)
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal("cannot open private cancellation fixture transaction")
	}
	defer tx.Rollback(f.ctx)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	out, err := f.store.DispatchMaterialTx(ctx, dispatchCancelTx{tx, cancel}, d)
	if !errors.Is(err, context.Canceled) || out != (WGDispatchMaterial{}) {
		t.Fatal("query-stage cancellation leaked material or hid cancellation")
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal("cannot roll back isolated canceled read transaction")
	}
	if !bytes.Equal(before, f.snapshot(t)) {
		t.Fatal("canceled dispatch changed immutable history")
	}
}

func TestWGDispatchClosedTransactionIsSanitized(t *testing.T) {
	f := cancelPGSetup(t)
	d := wgClaimOne(t, f.pool, f.ctx, testNode)
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal("cannot open private closed-Tx fixture")
	}
	if err = tx.Rollback(f.ctx); err != nil {
		t.Fatal("cannot close private fixture transaction")
	}
	out, err := f.store.DispatchMaterialTx(f.ctx, tx, d)
	if err != ErrWGStorage || out != (WGDispatchMaterial{}) {
		t.Fatal("closed transaction leaked driver detail or dispatch material")
	}
}

func TestWGDispatchCancelledDisabledResumeUsesGenerationTwo(t *testing.T) {
	f := cancelPGSetup(t)
	disabled := f.cancel(t, cancelOperation(961), false)
	f.requireClosed(t)
	next := wgResumeIntent(t, f.store, f.ctx, disabled, f.intent, f.box, cancelOperation(962))
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if _, err := f.store.ResumeTx(f.ctx, tx, next, disabled.Generation, disabled.Revision); err != nil {
			return err
		}
		return dispatchRegister(f.ctx, f.pool, tx, next.CommandID, cancelUserResource)
	})
	if err != nil {
		t.Fatal("cancelled-disabled resume transaction failed", err)
	}
	d := wgClaimOne(t, f.pool, f.ctx, testNode)

	m := dispatchRead(t, f, d)
	if d.ID != next.CommandID || d.Generation != 2 || m.Generation != 2 || m.Lifetime != next.CommandID || m.Lifetime == f.intent.CommandID || m.UserID != cancelUserResource || m.NodeID != testNode || m.ResourceID != f.intent.ResourceID || m.PSKBinding != next.PSKBinding || m.PSKEnvelope != next.PSKEnvelope {
		t.Fatal("cancelled-disabled resume dispatch selected old or unrelated identity")
	}
	f.requireClosed(t)
	if more, err := NewQueue(f.pool).Claim(f.ctx, testNode, 1, time.Minute); err != nil || len(more) != 0 {
		t.Fatal("cancelled generation one became dispatchable during resume")
	}
}
