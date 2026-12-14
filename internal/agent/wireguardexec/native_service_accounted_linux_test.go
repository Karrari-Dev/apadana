//go:build linux

package wireguardexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

type accountedServiceNative struct {
	*countedKernel
	reads int
	last  []wgnative.PeerCounters
}

func (n *accountedServiceNative) ReadCounters(ctx context.Context, iface wgnative.Interface) ([]wgnative.PeerCounters, error) {
	n.reads++
	values, err := n.real.ReadCounters(ctx, iface)
	n.last = append(n.last[:0], values...)
	return values, err
}

type accountedServiceSink struct {
	store *postgres.AccountingStore
	calls int
}

func accountedServiceComplete(t *testing.T, ctx context.Context, pool *pgxpool.Pool, wg *postgres.WireGuardStore, d postgres.Delivery, r journal.Receipt) postgres.WGPlacement {
	t.Helper()
	if r.CommandID != d.ID || r.NodeID != d.NodeID || r.ResourceID != d.ResourceID || r.Generation != d.Generation ||
		r.Revision != d.Revision || r.Operation != d.Operation || !bytes.Equal(r.Digest, d.Digest) || r.CompletedAt.IsZero() {
		t.Fatal("durable native receipt is not exact for the leased central delivery")
	}
	return linkedComplete(t, ctx, pool, wg, d)
}

func (s *accountedServiceSink) Deliver(ctx context.Context, nodeID string, samples []accounting.Sample) ([]telemetry.DeliveryReceipt, error) {
	s.calls++
	receipts, err := s.store.IngestBatch(ctx, nodeID, samples)
	if err != nil {
		return nil, err
	}
	out := make([]telemetry.DeliveryReceipt, len(receipts))
	for i, receipt := range receipts {
		out[i] = telemetry.DeliveryReceipt{Sample: receipt.Sample}
	}
	return out, nil
}

func accountedServiceCheckpoint(t *testing.T, ctx context.Context, pool *pgxpool.Pool, b journal.CounterBinding, want accounting.Sample) {
	t.Helper()
	var got accounting.Sample
	if err := pool.QueryRow(ctx, `SELECT lifetime,sequence,upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1`, b.Lifetime).
		Scan(&got.Lifetime, &got.Sequence, &got.UploadBytes, &got.DownloadBytes, &got.Terminal); err != nil || got != want {
		t.Fatal("central checkpoint differs from exact observed sample")
	}
	for _, query := range []string{
		`SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1`,
		`SELECT upload_bytes,download_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`,
	} {
		var up, down int64
		if err := pool.QueryRow(ctx, query, b.UserID).Scan(&up, &down); err != nil || up != want.UploadBytes || down != want.DownloadBytes {
			t.Fatal("central user/protocol totals differ from exact observed counters")
		}
	}
}

func accountedServiceFrame(t *testing.T, ctx context.Context, store *journal.Store, native *accountedServiceNative, b journal.CounterBinding, key [32]byte, terminal bool) accounting.Sample {
	t.Helper()
	frames, err := store.PendingCounterBatch(ctx, 256)
	if err != nil || len(frames) != 1 || frames[0].Binding != b || frames[0].Baseline != (accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}) {
		t.Fatal("expected one exactly bound durable native frame and zero baseline")
	}
	point, err := accountedPoint(native.last, key, b.Lifetime)
	v := frames[0].Sample
	if err != nil || v.Lifetime != b.Lifetime || v.Sequence <= 1 || v.Terminal != terminal ||
		v.UploadBytes != point.UploadBytes || v.DownloadBytes != point.DownloadBytes ||
		v.UploadBytes < kernelTransferSize || v.DownloadBytes < kernelTransferSize {
		t.Fatal("durable frame differs from the sampler's actual native RX/TX observation")
	}
	return v
}

func accountedServiceFlush(t *testing.T, ctx context.Context, pool *pgxpool.Pool, store *journal.Store, pump *telemetry.Pump, sink *accountedServiceSink, b journal.CounterBinding, sample accounting.Sample) {
	t.Helper()
	if n, err := pump.Flush(ctx); err != nil || n != 1 {
		t.Fatal("native sample was not delivered and exactly acknowledged")
	}
	accountedServiceCheckpoint(t, ctx, pool, b, sample)
	calls := sink.calls
	if n, err := pump.Flush(ctx); err != nil || n != 0 || sink.calls != calls {
		t.Fatal("empty retry repeated central accounting delivery")
	}
	if err := store.AcknowledgeCounterBatch(ctx, []accounting.Sample{sample}); err != nil {
		t.Fatal("duplicate exact local ACK was not idempotent")
	}
	receipts, err := sink.store.IngestBatch(ctx, node, []accounting.Sample{sample})
	if err != nil || len(receipts) != 1 || receipts[0].Sample != sample || !receipts[0].Duplicate || receipts[0].Credit != (accounting.Credit{}) {
		t.Fatal("duplicate central receipt credited observed bytes twice")
	}
	accountedServiceCheckpoint(t, ctx, pool, b, sample)
}

func TestNativeExecutorServiceAccountedTransfer(t *testing.T) {
	if os.Getenv("APADANA_NATIVE_TEST_DATABASE_URL_FILE") == "" {
		t.Skip("NOT_RUN: explicit private native PostgreSQL fixture required")
	}
	f := requireKernelFixture(t)
	defer clear(f.PSK[:])
	if f.ClientNamespace != "apdgo-client" {
		t.Fatal("accounted transfer requires the exact isolated synthetic client namespace")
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
	if _, err := ids.Setup(ctx, "NativeAccountedAdmin", phc, token, time.Now().Add(time.Hour)); err != nil {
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
	const createOperationID = "12345678-1234-4234-8234-123456789abc"
	created, err := service.Create(ctx, token, createOperationID, wgservice.CreateInput{Username: "NativeAccountedUser", Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"}, Active: true, NodeIDs: []int64{1}})
	if err != nil || created.Replay || !created.Account.Active || created.Account.ResourceID != createOperationID {
		t.Fatal("real service create did not commit desired synthetic user")
	}
	var peerID string
	if err := pool.QueryRow(ctx, `SELECT peer_resource_id::text FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND is_current`, created.Account.ResourceID, node).Scan(&peerID); err != nil {
		t.Fatal("real service did not commit exact user-to-peer mapping")
	}
	p, err := wg.Get(ctx, node, peerID)
	if err != nil || p.State != "pending" || p.Generation != 1 || p.AddressIPv4 != f.Peer.AddressIPv4 {
		t.Fatal("real service pending placement does not match isolated fixture address")
	}
	binding := journal.CounterBinding{Lifetime: p.Command.ID, NodeID: node, UserID: created.Account.ResourceID, ResourceID: peerID, Generation: 1, Protocol: "wireguard"}
	var ciphertexts, audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM protocol_secrets WHERE node_id=$1 AND resource_id=$2 AND octet_length(ciphertext)=48 AND octet_length(nonce)=12`, node, peerID).Scan(&ciphertexts); err != nil || ciphertexts != 2 {
		t.Fatal("real create did not persist exactly two bounded encrypted keys")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_wireguard_audit WHERE operation_id=$1 AND user_id=$2 AND kind='create'`, createOperationID, created.Account.ID).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("real create audit was not committed with desired state")
	}
	accountedServiceCheckpoint(t, ctx, pool, binding, accounting.Sample{Lifetime: binding.Lifetime, Sequence: 1})
	var registeredNode, registeredUser, registeredProtocol string
	if err := pool.QueryRow(ctx, `SELECT node_id::text,user_id::text,protocol FROM accounting_lifetimes WHERE lifetime=$1`, binding.Lifetime).
		Scan(&registeredNode, &registeredUser, &registeredProtocol); err != nil || registeredNode != binding.NodeID || registeredUser != binding.UserID || registeredProtocol != binding.Protocol {
		t.Fatal("real create baseline is not attributed to the exact node/user/protocol")
	}
	linkedCommandState(t, ctx, pool, p.Command.ID, "queued")
	if _, err := service.Export(ctx, token, created.Account.ID, 1); !errors.Is(err, wgservice.ErrNotReady) {
		t.Fatal("configuration became exportable before verified receipt ACK")
	}

	keys := wireguard.ClientKeys{PublicKey: p.PublicKey}
	defer keys.Clear()
	for _, field := range []struct {
		ref  wireguard.SecretRef
		kind string
		out  *[32]byte
	}{{p.PSKRef, secretbox.KindWireGuardPSK, &keys.PresharedKey}, {p.PrivateRef, secretbox.KindWireGuardPrivateKey, &keys.PrivateKey}} {
		b := secretbox.Binding{SecretID: field.ref.ID, NodeID: node, ResourceID: peerID, Generation: p.Generation, CredentialRevision: p.CredentialRevision, Version: field.ref.Version, Kind: field.kind}
		envelope, err := secretStore.Get(ctx, b)
		if err != nil {
			t.Fatal("service-generated encrypted key binding not readable")
		}
		plain, err := box.Open(b, envelope)
		if err != nil {
			t.Fatal("service-generated key failed authenticated decryption")
		}
		*field.out = plain
		clear(plain[:])
	}
	if wireguard.ValidateClientKeys(keys) != nil {
		t.Fatal("service-generated private/public pair is invalid")
	}
	driver := requireKernelTargetAbsent(t, f)
	peer := wgnative.Peer{PublicKey: p.PublicKey, AddressIPv4: p.AddressIPv4}
	if observed, err := driver.Observe(ctx, f.Interface, peer, nil); err != nil || observed.Present || observed.AddressInUse {
		t.Fatal("generated target must initially be absent and unassigned")
	}

	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if err := driver.Remove(cleanup, f.Interface, peer.PublicKey, allowKernelCleanup); err != nil {
			t.Error("service-generated native target cleanup failed")
		}
	})
	store, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), node)
	if err != nil {
		t.Fatal("isolated accounted journal unavailable")
	}
	native := &accountedServiceNative{countedKernel: &countedKernel{real: driver}}
	secrets := &linkedSecrets{store: secretStore, box: box}
	resolver := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: f.Interface, Pool: f.Pool, ServerAddress: f.ServerAddress}}
	executor, err := New(node, store, resolver, native, &testAuthority{}, secrets)
	if err != nil {
		_ = store.Close()
		t.Fatal("isolated accounted executor unavailable")
	}
	t.Cleanup(func() {
		if err := executor.Close(); err != nil {
			t.Error("accounted executor close failed")
		}
		if err := store.Close(); err != nil {
			t.Error("accounted journal close failed")
		}
	})
	q := postgres.NewQueue(pool)
	delivery := linkedClaim(t, ctx, q, p.Command.ID)
	receipt, err := executor.ApplyAccounted(ctx, caller(), delivery.Command, binding)
	if err != nil || receipt.CommandID != delivery.ID || native.mutationStarts != 1 {
		t.Fatal("real accounted ensure did not produce one verified durable receipt")
	}
	starts, observes, calls := native.mutationStarts, native.observes, secrets.calls
	if replay, err := executor.ApplyAccounted(ctx, caller(), delivery.Command, binding); err != nil || !reflect.DeepEqual(replay, receipt) || native.mutationStarts != starts || native.observes != observes || secrets.calls != calls {
		t.Fatal("accounted ensure replay repeated native work or changed receipt")
	}
	if active := accountedServiceComplete(t, ctx, pool, wg, delivery, receipt); active.State != "active" {
		t.Fatal("verified receipt ACK did not activate placement")
	}
	exported, err := service.Export(ctx, token, created.Account.ID, 1)
	if err != nil || exported.Content == "" || exported.QRPayload != exported.Content ||
		!strings.Contains(exported.Content, "PrivateKey = "+base64.StdEncoding.EncodeToString(keys.PrivateKey[:])) ||
		!strings.Contains(exported.Content, "PresharedKey = "+base64.StdEncoding.EncodeToString(keys.PresharedKey[:])) ||
		!strings.Contains(exported.Content, "PublicKey = "+base64.StdEncoding.EncodeToString(f.Interface.PublicKey[:])) ||
		!strings.Contains(exported.Content, "Address = "+p.AddressIPv4.String()) {
		t.Fatal("verified export did not render the same authenticated key pair and address")
	}

	exported.Content, exported.QRPayload = "", ""
	f.Peer, f.PSK = peer, keys.PresharedKey
	rekeyClientIdentity(t, ctx, root, f, keys)
	rekeyTransfer(t, ctx, f)
	reads := native.reads
	result, err := executor.SampleCounters(ctx, caller(), ifaceID)
	if err != nil || result != (CounterResult{KnownPeers: 1, Recorded: 1}) || native.reads != reads+1 {
		t.Fatal("actual sampler did not read exactly one interface and record its owned peer")
	}
	sample := accountedServiceFrame(t, ctx, store, native, binding, peer.PublicKey, false)
	sink := &accountedServiceSink{store: postgres.NewAccountingStore(pool)}
	pump, err := telemetry.New(node, store, sink, 256)
	if err != nil {
		t.Fatal("transport-neutral telemetry pump unavailable")
	}
	accountedServiceFlush(t, ctx, pool, store, pump, sink, binding, sample)

	var removing postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		removing, err = wg.RemoveVersionTx(ctx, tx, node, peerID, "12345678-1234-4234-8234-123456789abd", 1, p.Revision)
		return err
	}); err != nil {
		t.Fatal("real removal intent transaction failed")
	}
	removeDelivery := linkedClaim(t, ctx, q, removing.Command.ID)
	secrets.unavailable = true
	secretCalls, reads := secrets.calls, native.reads
	removeReceipt, err := executor.ApplyAccounted(ctx, caller(), removeDelivery.Command, binding)
	if err != nil || removeReceipt.CommandID != removeDelivery.ID || native.removes != 1 || native.reads != reads+1 || secrets.calls != secretCalls {
		t.Fatal("accounted removal failed or requested unavailable key material")
	}
	if observed, err := driver.Observe(ctx, f.Interface, peer, nil); err != nil || observed.Present {
		t.Fatal("accounted removal did not leave native peer absent")
	}
	if terminal, err := store.CheckCounterCommand(ctx, removeDelivery.Command, identity(node, resolver.value), binding); err != nil || !terminal {
		t.Fatal("atomic local removal receipt and terminal association not durable")
	}
	final := accountedServiceFrame(t, ctx, store, native, binding, peer.PublicKey, true)
	if final.Sequence <= sample.Sequence || final.UploadBytes < sample.UploadBytes || final.DownloadBytes < sample.DownloadBytes {
		t.Fatal("terminal observation regressed prior acknowledged native sample")
	}
	if retired := accountedServiceComplete(t, ctx, pool, wg, removeDelivery, removeReceipt); retired.State != "retired" {
		t.Fatal("central removal ACK did not retire placement")
	}
	accountedServiceFlush(t, ctx, pool, store, pump, sink, binding, final)
	t.Logf("real service/create/export + kernel transfer + observed-sample accounting passed: application_each_direction=%d observed_upload=%d observed_download=%d terminal=true; read-to-remove packet window not quiesced", kernelTransferSize, final.UploadBytes, final.DownloadBytes)
}
