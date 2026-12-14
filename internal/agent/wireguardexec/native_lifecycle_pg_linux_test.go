//go:build linux

package wireguardexec

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

func TestNativeExecutorPostgresSuspendResumeSameIdentity(t *testing.T) {
	if os.Getenv("APADANA_NATIVE_TEST_DATABASE_URL_FILE") == "" {
		t.Skip("NOT_RUN: explicit private native PostgreSQL fixture required")
	}
	f := requireKernelFixture(t)
	defer clear(f.PSK[:])
	root := linkedFixtureRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	pool := linkedPostgres(t, root, ctx)
	wg, err := postgres.NewWireGuardStore(pool)
	if err != nil {
		t.Fatal("lifecycle placement store unavailable")
	}
	secretStore, err := postgres.NewSecretStore(pool)
	if err != nil {
		t.Fatal("lifecycle secret store unavailable")
	}
	q := postgres.NewQueue(pool)
	var master [32]byte
	if _, err := rand.Read(master[:]); err != nil {
		t.Fatal("synthetic lifecycle keyring entropy failed")
	}
	const keyID = "abcdefab-cdef-4abc-8def-abcdefabcdef"
	box, err := secretbox.New(map[string][32]byte{keyID: master}, keyID)
	clear(master[:])
	if err != nil {
		t.Fatal("synthetic lifecycle keyring failed")
	}
	keys := linkedClientKeys(t, root, f)
	defer keys.Clear()
	first := linkedProvision(t, box, keys, 1)
	iface := postgres.WGInterface{ID: ifaceID, NodeID: node, Pool: f.Pool, ServerAddress: f.ServerAddress, PublicKey: f.Interface.PublicKey, Endpoint: "192.0.2.1:51900", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return wg.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal("lifecycle trusted interface registration failed")
	}
	driver := requireKernelTargetAbsent(t, f)
	store, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), node)
	if err != nil {
		t.Fatal("lifecycle durable journal unavailable")
	}
	native := &countedKernel{real: driver}
	secrets := &linkedSecrets{store: secretStore, box: box}
	resolver := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: f.Interface, Pool: f.Pool, ServerAddress: f.ServerAddress}}
	executor, err := New(node, store, resolver, native, &testAuthority{}, secrets)
	if err != nil {
		_ = store.Close()
		t.Fatal("lifecycle executor unavailable")
	}
	t.Cleanup(func() {
		if err := executor.Close(); err != nil {
			t.Error("lifecycle executor close failed")
		}
		if err := store.Close(); err != nil {
			t.Error("lifecycle journal close failed")
		}
	})

	initial := linkedPut(t, ctx, pool, wg, first)
	if initial.State != "pending" || initial.Generation != 1 || initial.Revision != 1 || initial.AddressIPv4 != f.Peer.AddressIPv4 {
		t.Fatal("lifecycle initial placement mismatch")
	}
	initialDelivery := linkedClaim(t, ctx, q, initial.Command.ID)
	initialReceipt := linkedApply(t, ctx, executor, initialDelivery)
	active := linkedComplete(t, ctx, pool, wg, initialDelivery)
	if active.State != "active" || native.ensures != 1 || native.removes != 0 || native.mutationStarts != 1 {
		t.Fatal("initial lifecycle ensure did not make exactly one mutation")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, &f.PSK); err != nil || !o.Present || !o.Matches {
		t.Fatal("initial lifecycle peer is not exact in the kernel")
	}

	const suspend1ID = "66666666-3333-4333-8333-000000000001"
	var disabling postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		disabling, err = wg.SuspendTx(ctx, tx, node, active.ResourceID, suspend1ID, active.Generation, active.Revision)
		return err
	}); err != nil {
		t.Fatal("lifecycle suspend publish failed")
	}
	if disabling.State != "disabling" || disabling.AddressIPv4 != active.AddressIPv4 || disabling.PublicKey != active.PublicKey || disabling.PSKRef != active.PSKRef || disabling.PrivateRef != active.PrivateRef {
		t.Fatal("suspend changed reserved identity")
	}
	suspendDelivery := linkedClaim(t, ctx, q, suspend1ID)
	secrets.unavailable = true
	secretCalls := secrets.calls
	suspendReceipt := linkedApply(t, ctx, executor, suspendDelivery)
	if secrets.calls != secretCalls || native.ensures != 1 || native.removes != 1 || native.mutationStarts != 2 {
		t.Fatal("suspend fetched a secret or repeated native mutation")
	}
	secrets.unavailable = false
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, nil); err != nil || o.Present || o.AddressInUse {
		t.Fatal("suspended peer is not absent in the kernel")
	}
	disabled := linkedComplete(t, ctx, pool, wg, suspendDelivery)
	if disabled.State != "disabled" || disabled.AddressIPv4 != active.AddressIPv4 || disabled.PublicKey != active.PublicKey || disabled.PSKRef != active.PSKRef || disabled.PrivateRef != active.PrivateRef {
		t.Fatal("disabled placement lost identity reservation")
	}

	oldPSKEnvelope, err := secretStore.Get(ctx, first.PSKBinding)
	if err != nil {
		t.Fatal("suspend lost committed PSK envelope")
	}
	oldPrivateEnvelope, err := secretStore.Get(ctx, first.PrivateBinding)
	if err != nil {
		t.Fatal("suspend lost committed private envelope")
	}
	oldPSK, err := box.Open(first.PSKBinding, oldPSKEnvelope)
	if err != nil {
		t.Fatal("suspend PSK binding did not authenticate")
	}
	defer clear(oldPSK[:])
	oldPrivate, err := box.Open(first.PrivateBinding, oldPrivateEnvelope)
	if err != nil {
		t.Fatal("suspend private binding did not authenticate")
	}
	defer clear(oldPrivate[:])
	if oldPSK != keys.PresharedKey || oldPrivate != keys.PrivateKey || wireguard.ValidateClientKeys(wireguard.ClientKeys{PrivateKey: oldPrivate, PublicKey: disabled.PublicKey, PresharedKey: oldPSK}) != nil {
		t.Fatal("suspend changed ciphertext-derived client identity")
	}
	resume := first
	resume.CommandID = "66666666-3333-4333-8333-000000000002"
	resume.Generation = disabled.Generation + 1
	resume.Revision = 1
	resume.PSKBinding.Generation = resume.Generation
	resume.PrivateBinding.Generation = resume.Generation
	resume.PSKBinding.Version++
	resume.PrivateBinding.Version++
	resume.PSKEnvelope, err = box.Seal(resume.PSKBinding, oldPSK)
	if err != nil {
		t.Fatal("cannot rebind synthetic resume PSK")
	}
	resume.PrivateEnvelope, err = box.Seal(resume.PrivateBinding, oldPrivate)
	if err != nil {
		t.Fatal("cannot rebind synthetic resume private scalar")
	}
	var pending postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		pending, err = wg.ResumeTx(ctx, tx, resume, disabled.Generation, disabled.Revision)
		return err
	}); err != nil {
		t.Fatal("lifecycle resume publish failed")
	}
	if pending.State != "pending" || pending.Generation != 2 || pending.Revision != 1 || pending.CredentialRevision != active.CredentialRevision || pending.AddressIPv4 != active.AddressIPv4 || pending.PublicKey != active.PublicKey || pending.PSKRef.ID != active.PSKRef.ID || pending.PSKRef.Version != 2 || pending.PrivateRef.ID != active.PrivateRef.ID || pending.PrivateRef.Version != 2 {
		t.Fatal("resume did not preserve identity with a new journal generation")
	}
	for _, material := range []struct {
		binding secretbox.Binding
		old     [32]byte
	}{{resume.PSKBinding, oldPSK}, {resume.PrivateBinding, oldPrivate}} {
		envelope, err := secretStore.Get(ctx, material.binding)
		if err != nil {
			clear(material.old[:])
			t.Fatal("resume committed encrypted material missing")
		}
		plain, err := box.Open(material.binding, envelope)
		equal := plain == material.old
		clear(plain[:])
		clear(material.old[:])
		if err != nil || !equal {
			t.Fatal("resume regenerated or failed to authenticate client material")
		}
	}
	resumeDelivery := linkedClaim(t, ctx, q, resume.CommandID)
	linkedApply(t, ctx, executor, resumeDelivery)
	resumed := linkedComplete(t, ctx, pool, wg, resumeDelivery)
	if resumed.State != "active" || resumed.Generation != 2 || native.ensures != 2 || native.removes != 1 || native.mutationStarts != 3 {
		t.Fatal("resumed ensure did not make exactly one new mutation")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, &f.PSK); err != nil || !o.Present || !o.Matches {
		t.Fatal("same-key resumed peer is not exact in kernel")
	}

	observes, ensures, removes, starts, calls := native.observes, native.ensures, native.removes, native.mutationStarts, secrets.calls
	secrets.unavailable = true
	if got := linkedPut(t, ctx, pool, wg, first); got.State != "active" || got.Generation != 2 || got.Command.ID != resume.CommandID {
		t.Fatal("old provision replay changed resumed desired state")
	}
	if replay := linkedApply(t, ctx, executor, initialDelivery); !reflect.DeepEqual(replay, initialReceipt) {
		t.Fatal("old ensure receipt replay changed")
	}
	if replay := linkedApply(t, ctx, executor, suspendDelivery); !reflect.DeepEqual(replay, suspendReceipt) {
		t.Fatal("old suspend receipt replay changed")
	}
	for _, old := range []postgres.Delivery{initialDelivery, suspendDelivery} {
		if got := linkedComplete(t, ctx, pool, wg, old); got.State != "active" || got.Generation != 2 || got.Command.ID != resume.CommandID {
			t.Fatal("old ACK rolled resumed placement backward")
		}
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		got, err := wg.SuspendTx(ctx, tx, node, first.ResourceID, suspend1ID, 1, 1)
		if err == nil && (got.Generation != 2 || got.State != "active") {
			t.Fatal("old suspend request changed current state")
		}
		return err
	}); err != nil {
		t.Fatal("old suspend request replay failed")
	}
	stale := initialDelivery.Command
	stale.ID = "66666666-3333-4333-8333-000000000003"
	stale.Revision = 3
	if receipt, err := executor.Apply(ctx, caller(), stale); err == nil || receipt.CommandID != "" {
		t.Fatal("fresh stale generation-one command was accepted")
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := wg.RemoveVersionTx(ctx, tx, node, first.ResourceID, "66666666-3333-4333-8333-000000000004", 1, 1)
		return err
	}); !errors.Is(err, postgres.ErrWGConflict) {
		t.Fatal("legacy revision-only delete crossed generation fence")
	}
	if native.observes != observes || native.ensures != ensures || native.removes != removes || native.mutationStarts != starts || secrets.calls != calls {
		t.Fatal("old request or ACK replay reached native/secret work")
	}
	secrets.unavailable = false
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, &f.PSK); err != nil || !o.Present || !o.Matches {
		t.Fatal("generation-one replay removed resumed peer")
	}

	const suspend2ID = "66666666-3333-4333-8333-000000000005"
	var disabling2 postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		disabling2, err = wg.SuspendTx(ctx, tx, node, resumed.ResourceID, suspend2ID, resumed.Generation, resumed.Revision)
		return err
	}); err != nil || disabling2.State != "disabling" {
		t.Fatal("second suspend publish failed")
	}
	secondRemove := linkedClaim(t, ctx, q, suspend2ID)
	secrets.unavailable = true
	linkedApply(t, ctx, executor, secondRemove)
	disabled2 := linkedComplete(t, ctx, pool, wg, secondRemove)
	if disabled2.State != "disabled" || disabled2.Generation != 2 || native.ensures != 2 || native.removes != 2 || native.mutationStarts != 4 {
		t.Fatal("second native suspend was not exact")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, nil); err != nil || o.Present {
		t.Fatal("second suspended peer survived in kernel")
	}
	const deleteID = "66666666-3333-4333-8333-000000000006"
	var retired postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		retired, err = wg.RemoveVersionTx(ctx, tx, node, disabled2.ResourceID, deleteID, disabled2.Generation, disabled2.Revision)
		return err
	}); err != nil || retired.State != "retired" || retired.Command.ID != secondRemove.ID {
		t.Fatal("delete-disabled invented another native remove")
	}
	var commands, encrypted, operations int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sync_commands),(SELECT count(*) FROM protocol_secrets),(SELECT count(*) FROM wireguard_operations)`).Scan(&commands, &encrypted, &operations); err != nil || commands != 4 || encrypted != 4 || operations != 5 {
		t.Fatal("lifecycle queue/encrypted/history inventory mismatch")
	}
	var proof string
	if err := pool.QueryRow(ctx, `SELECT command_proof_id::text FROM wireguard_operations WHERE id=$1`, deleteID).Scan(&proof); err != nil || proof != secondRemove.ID {
		t.Fatal("delete-disabled lacks the real applied remove proof")
	}
	beforeStarts, beforeRemoves, beforeObserves, beforeCalls := native.mutationStarts, native.removes, native.observes, secrets.calls
	linkedApply(t, ctx, executor, secondRemove)
	if got := linkedComplete(t, ctx, pool, wg, secondRemove); got.State != "retired" {
		t.Fatal("remove ACK replay revived deleted placement")
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		got, err := wg.RemoveVersionTx(ctx, tx, node, disabled2.ResourceID, deleteID, disabled2.Generation, disabled2.Revision)
		if err == nil && got.State != "retired" {
			t.Fatal("delete-disabled replay changed state")
		}
		return err
	}); err != nil {
		t.Fatal("delete-disabled replay failed")
	}
	if native.mutationStarts != beforeStarts || native.removes != beforeRemoves || native.observes != beforeObserves || secrets.calls != beforeCalls {
		t.Fatal("delete-disabled or replay performed native work")
	}
	if pending, err := q.Claim(ctx, node, 1, time.Minute); err != nil || len(pending) != 0 {
		t.Fatal("lifecycle outbox did not drain")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, nil); err != nil || o.Present {
		t.Fatal("deleted disabled peer present in kernel")
	}
	t.Log("linked lifecycle verified: same ciphertext-derived keys/publickey/IP across suspend and generation2 resume; stale request/ACK replay caused zero native work; deleteDisabled reused applied proof with no enqueue; native authorized mutations=4 (ensure=2, remove=2)")
}
