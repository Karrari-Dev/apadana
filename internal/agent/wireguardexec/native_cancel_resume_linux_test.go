//go:build linux

package wireguardexec

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"apadana.local/apadana/internal/agent/telemetry"
	"apadana.local/apadana/internal/domain/accounting"
	panelidentity "apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type cancelResumeKernel struct {
	*accountedServiceNative
	beforeEnsure func(context.Context) error
}

func (n *cancelResumeKernel) Ensure(ctx context.Context, iface wgnative.Interface, peer wgnative.Peer, psk [32]byte, guard wgnative.MutationGuard) error {
	if err := n.beforeEnsure(ctx); err != nil {
		return err
	}
	return n.accountedServiceNative.Ensure(ctx, iface, peer, psk, guard)
}

func cancelResumeOriginalZero(t *testing.T, ctx context.Context, pool *pgxpool.Pool, initial postgres.WGPlacement, userID string) {
	t.Helper()
	var valid bool
	err := pool.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM accounting_lifetimes a JOIN sync_commands c ON c.id::text=a.lifetime
 JOIN wireguard_cancellations x ON x.ensure_id=c.id AND x.lifetime=a.lifetime
 WHERE a.lifetime=$1 AND a.node_id=$2 AND a.user_id=$3 AND a.protocol='wireguard'
 AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal
 AND a.sequence=2 AND a.upload_bytes=0 AND a.download_bytes=0 AND a.terminal
 AND c.state='superseded' AND c.attempts=0 AND c.operation='ensure'
 AND c.lease_token IS NULL AND c.lease_until IS NULL AND c.completed_lease_token IS NULL
 AND c.finished_at IS NOT NULL AND c.error_code IS NULL
 AND NOT x.retire AND x.parent_operation_id IS NULL
 AND x.node_id=$2 AND x.resource_id=$4 AND x.user_id=$3
)`, initial.Command.ID, initial.NodeID, userID, initial.ResourceID).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("initial never-dispatched generation lost its separate zero cancellation proof")
	}
}

func cancelResumeMaterial(t *testing.T, ctx context.Context, secrets *postgres.SecretStore, box *secretbox.Box, p postgres.WGPlacement) wireguard.ClientKeys {
	t.Helper()
	keys := wireguard.ClientKeys{PublicKey: p.PublicKey}
	for _, field := range []struct {
		ref  wireguard.SecretRef
		kind string
		out  *[32]byte
	}{{p.PSKRef, secretbox.KindWireGuardPSK, &keys.PresharedKey}, {p.PrivateRef, secretbox.KindWireGuardPrivateKey, &keys.PrivateKey}} {
		binding := secretbox.Binding{SecretID: field.ref.ID, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: p.Generation, CredentialRevision: p.CredentialRevision, Version: field.ref.Version, Kind: field.kind}
		envelope, err := secrets.Get(ctx, binding)
		if err != nil {
			keys.Clear()
			t.Fatal("synthetic generation-bound envelope unavailable")
		}
		plain, err := box.Open(binding, envelope)
		if err != nil {
			keys.Clear()
			t.Fatal("synthetic generation-bound envelope did not authenticate")
		}
		*field.out = plain
		clear(plain[:])
	}
	if wireguard.ValidateClientKeys(keys) != nil {
		keys.Clear()
		t.Fatal("synthetic generation-bound key pair is invalid")
	}
	return keys
}

func TestNativeExecutorNeverDispatchedResumeFirstSeenGenerationTwo(t *testing.T) {
	if os.Getenv("APADANA_NATIVE_TEST_DATABASE_URL_FILE") == "" {
		t.Skip("NOT_RUN: explicit private native PostgreSQL fixture required")
	}
	f := requireKernelFixture(t)
	defer clear(f.PSK[:])
	if f.ClientNamespace != "apdgo-client" {
		t.Fatal("cancel/resume requires the exact isolated synthetic client namespace")
	}
	root := linkedFixtureRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	pool := linkedPostgres(t, root, ctx)
	ids, err := panelidentity.NewStore(pool)
	if err != nil {
		t.Fatal("synthetic identity store unavailable")
	}
	var token, master [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal("synthetic session generation failed")
	}
	defer clear(token[:])

	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	if _, err := ids.Setup(ctx, "NativeCancelResumeAdmin", phc, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal("synthetic identity/session setup failed")
	}
	userStore, err := users.NewStore(pool)
	if err != nil {
		t.Fatal("synthetic user store unavailable")
	}
	wg, err := postgres.NewWireGuardStore(pool)
	if err != nil {
		t.Fatal("synthetic placement store unavailable")
	}
	secretStore, err := postgres.NewSecretStore(pool)
	if err != nil {
		t.Fatal("synthetic encrypted secret store unavailable")
	}
	if _, err := rand.Read(master[:]); err != nil {
		t.Fatal("synthetic master generation failed")
	}
	box, err := secretbox.New(map[string][32]byte{"abcdefab-cdef-4abc-8def-abcdefabcdef": master}, "abcdefab-cdef-4abc-8def-abcdefabcdef")
	clear(master[:])
	if err != nil {
		t.Fatal("synthetic immutable keyring unavailable")
	}
	iface := postgres.WGInterface{ID: ifaceID, NodeID: node, Pool: f.Pool, ServerAddress: f.ServerAddress, PublicKey: f.Interface.PublicKey, Endpoint: "192.0.2.1:51900", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := userStore.RegisterLocationTx(ctx, tx, users.Location{ID: 1, NodeID: node, Name: "Synthetic Main", Main: true}); err != nil {
			return err
		}
		return wg.RegisterInterfaceTx(ctx, tx, iface)
	}); err != nil {
		t.Fatal("synthetic main location/interface registration failed")
	}
	service, err := wgservice.New(wgservice.Config{Pool: pool, Identity: ids, Users: userStore, WireGuard: wg, Secrets: secretStore, Box: box, Interfaces: map[string]string{node: ifaceID}})
	if err != nil {
		t.Fatal("real user/WireGuard service unavailable")
	}
	created, err := service.Create(ctx, token, "12345678-1234-4234-8234-123456789c01", wgservice.CreateInput{Username: "NativeCancelResumeUser", Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []int64{1}})
	if err != nil || created.Replay || !created.Account.Active {
		t.Fatal("real service create did not commit desired synthetic user")
	}
	var peerID string
	if err := pool.QueryRow(ctx, `SELECT peer_resource_id::text FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND is_current`, created.Account.ResourceID, node).Scan(&peerID); err != nil {
		t.Fatal("real service did not commit exact user-to-peer mapping")
	}
	initial, err := wg.Get(ctx, node, peerID)
	if err != nil || initial.State != "pending" || initial.Generation != 1 || initial.Revision != 1 || initial.AddressIPv4 != f.Peer.AddressIPv4 {
		t.Fatal("fresh synthetic pending placement does not match isolated fixture")
	}
	originalKeys := cancelResumeMaterial(t, ctx, secretStore, box, initial)
	defer originalKeys.Clear()
	oldBinding := journal.CounterBinding{Lifetime: initial.Command.ID, NodeID: node, UserID: created.Account.ResourceID, ResourceID: peerID, Generation: 1, Protocol: "wireguard"}
	accountedServiceCheckpoint(t, ctx, pool, oldBinding, accounting.Sample{Lifetime: oldBinding.Lifetime, Sequence: 1})
	disabled, err := service.Change(ctx, token, "12345678-1234-4234-8234-123456789c02", created.Account.ID, created.Account.Revision, wgservice.ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
	if err != nil || disabled.Replay || disabled.Account.Active {
		t.Fatal("real service did not cancel the never-dispatched initial ensure")
	}
	cancelResumeOriginalZero(t, ctx, pool, initial, created.Account.ResourceID)
	q := postgres.NewQueue(pool)
	if deliveries, err := q.Claim(ctx, node, 1, time.Minute); err != nil || len(deliveries) != 0 {
		t.Fatal("centrally cancelled generation remained deliverable")
	}
	resumed, err := service.Change(ctx, token, "12345678-1234-4234-8234-123456789c03", disabled.Account.ID, disabled.Account.Revision, wgservice.ChangeInput{Active: users.Field[bool]{Present: true, Value: true}})
	if err != nil || resumed.Replay || !resumed.Account.Active {
		t.Fatal("real service did not commit cancelled-disabled resume")
	}
	current, err := wg.Get(ctx, node, peerID)
	if err != nil || current.State != "pending" || current.Generation != 2 || current.Revision != 1 || current.ResourceID != initial.ResourceID || current.PublicKey != initial.PublicKey || current.AddressIPv4 != initial.AddressIPv4 || current.CredentialRevision != initial.CredentialRevision || current.Command.ID == initial.Command.ID || current.PSKRef.Version != initial.PSKRef.Version+1 || current.PrivateRef.Version != initial.PrivateRef.Version+1 {
		t.Fatal("cancelled resume did not preserve identity with a new generation/ref lifetime")
	}
	keys := cancelResumeMaterial(t, ctx, secretStore, box, current)
	defer keys.Clear()
	if keys != originalKeys {
		t.Fatal("cancelled resume changed the preserved private key or PSK")
	}
	binding := oldBinding
	binding.Lifetime, binding.Generation = current.Command.ID, 2
	accountedServiceCheckpoint(t, ctx, pool, binding, accounting.Sample{Lifetime: binding.Lifetime, Sequence: 1})
	if _, err := service.Export(ctx, token, resumed.Account.ID, 1); !errors.Is(err, wgservice.ErrNotReady) {
		t.Fatal("resumed configuration exported before its actual native receipt ACK")
	}

	driver := requireKernelTargetAbsent(t, f)
	peer := wgnative.Peer{PublicKey: current.PublicKey, AddressIPv4: current.AddressIPv4}
	if observed, err := driver.Observe(ctx, f.Interface, peer, nil); err != nil || observed.Present || observed.AddressInUse {
		t.Fatal("resumed synthetic target must initially be absent and unassigned")
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if err := driver.Remove(cleanup, f.Interface, peer.PublicKey, allowKernelCleanup); err != nil {
			t.Error("cancel/resume native target cleanup failed")
		}
	})
	store, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), node)
	if err != nil {
		t.Fatal("fresh isolated accounted journal unavailable")
	}
	resolver := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: f.Interface, Pool: f.Pool, ServerAddress: f.ServerAddress}}
	stamp := identity(node, resolver.value)
	for _, p := range []postgres.WGPlacement{initial, current} {
		view, err := store.LookupPeer(ctx, p.Command, stamp)
		if err != nil || view.Binding != nil || view.Reservation != nil {
			_ = store.Close()
			t.Fatal("first-seen journal unexpectedly contains peer/command history")
		}
	}
	for _, b := range []journal.CounterBinding{oldBinding, binding} {
		if _, err := store.CheckCounterBinding(ctx, b); !errors.Is(err, journal.ErrCounterMissing) {
			_ = store.Close()
			t.Fatal("first-seen journal unexpectedly contains a local counter baseline")
		}
	}
	native := &cancelResumeKernel{accountedServiceNative: &accountedServiceNative{countedKernel: &countedKernel{real: driver}}}
	zeroBeforeNative := false
	native.beforeEnsure = func(effectContext context.Context) error {
		terminal, err := store.CheckCounterCommand(effectContext, current.Command, stamp, binding)
		if err != nil || terminal {
			return wgnative.ErrNative
		}
		if _, err := store.CheckCounterBinding(effectContext, oldBinding); !errors.Is(err, journal.ErrCounterMissing) {
			return wgnative.ErrNative
		}
		zeroBeforeNative = true
		return nil
	}
	secrets := &linkedSecrets{store: secretStore, box: box}
	executor, err := New(node, store, resolver, native, &testAuthority{}, secrets)
	if err != nil {
		_ = store.Close()
		t.Fatal("first-seen accounted executor unavailable")
	}
	t.Cleanup(func() {
		if err := executor.Close(); err != nil {
			t.Error("cancel/resume executor close failed")
		}
		if err := store.Close(); err != nil {
			t.Error("cancel/resume journal close failed")
		}
	})
	delivery := linkedClaim(t, ctx, q, current.Command.ID)
	receipt, err := executor.ApplyAccounted(ctx, caller(), delivery.Command, binding)
	if err != nil || !zeroBeforeNative || receipt.Generation != 2 || native.mutationStarts != 1 || native.ensures != 1 {
		t.Fatal("first-seen generation two failed to bind baseline before one real native ensure")
	}
	if observed, err := driver.Observe(ctx, f.Interface, peer, &keys.PresharedKey); err != nil || !observed.Present || !observed.Matches || observed.AddressInUse {
		t.Fatal("first-seen generation two did not produce the exact real native peer")
	}
	if view, err := store.LookupPeer(ctx, current.Command, stamp); err != nil || view.Binding == nil || view.Binding.Generation != 2 || view.Binding.State != "active" || view.Reservation == nil || view.Reservation.Receipt == nil {
		t.Fatal("first-seen generation two did not persist ownership and receipt")
	}
	if _, err := store.LookupPeer(ctx, initial.Command, stamp); !errors.Is(err, journal.ErrStale) {
		t.Fatal("first-seen generation two did not fence the older undelivered generation")
	}
	if _, err := store.CheckCounterBinding(ctx, oldBinding); !errors.Is(err, journal.ErrCounterMissing) {
		t.Fatal("executor fabricated the centrally cancelled old baseline locally")
	}
	starts, observes, calls := native.mutationStarts, native.observes, secrets.calls
	if replay, err := executor.ApplyAccounted(ctx, caller(), delivery.Command, binding); err != nil || !reflect.DeepEqual(replay, receipt) || native.mutationStarts != starts || native.observes != observes || secrets.calls != calls {
		t.Fatal("first-seen generation-two receipt replay repeated native/secret work")
	}
	if active := accountedServiceComplete(t, ctx, pool, wg, delivery, receipt); active.State != "active" || active.Generation != 2 {
		t.Fatal("actual first-seen generation-two receipt ACK did not activate central state")
	}
	if exported, err := service.Export(ctx, token, resumed.Account.ID, 1); err != nil || exported.Content == "" {
		t.Fatal("actual resumed receipt ACK did not unlock real service export")
	} else {

		exported.Content, exported.QRPayload = "", ""
	}
	targets, err := store.CounterTargets(ctx, ifaceID)
	if err != nil || len(targets) != 1 || targets[0].Binding != binding || targets[0].PublicKey != peer.PublicKey {
		t.Fatal("sampler did not select only the newly registered generation-two lifetime")
	}
	f.Peer, f.PSK = peer, keys.PresharedKey
	rekeyClientIdentity(t, ctx, root, f, keys)
	rekeyTransfer(t, ctx, f)
	reads := native.reads
	if result, err := executor.SampleCounters(ctx, caller(), ifaceID); err != nil || result != (CounterResult{KnownPeers: 1, Recorded: 1}) || native.reads != reads+1 {
		t.Fatal("first-seen generation-two counters were not sampled once through the real native reader")
	}
	sample := accountedServiceFrame(t, ctx, store, native.accountedServiceNative, binding, peer.PublicKey, false)
	sink := &accountedServiceSink{store: postgres.NewAccountingStore(pool)}
	pump, err := telemetry.New(node, store, sink, 256)
	if err != nil {
		t.Fatal("transport-neutral first-seen generation-two pump unavailable")
	}
	accountedServiceFlush(t, ctx, pool, store, pump, sink, binding, sample)
	cancelResumeOriginalZero(t, ctx, pool, initial, created.Account.ResourceID)
	t.Logf("cancelled initial ensure never dispatched; first_seen_generation=2 native_ensure=1 replay_effects=0 application_each_direction=%d observed_upload=%d observed_download=%d old_central_lifetime_terminal_zero=true old_local_lifetime_absent=true", kernelTransferSize, sample.UploadBytes, sample.DownloadBytes)
}
