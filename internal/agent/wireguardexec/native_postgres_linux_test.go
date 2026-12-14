//go:build linux

package wireguardexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

var linkedFixtureRootPattern = regexp.MustCompile(`^/root/apadana-go-lab/native-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)

func linkedPrivateFile(t *testing.T, path string, limit int64) []byte {
	t.Helper()
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			t.Fatal("unsafe linked fixture ancestor")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			t.Fatal("untrusted linked fixture ancestor owner")
		}
		if parent == "/" {
			break
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("private linked fixture file unavailable")
	}
	h := os.NewFile(uintptr(fd), "private-linked-fixture")
	defer h.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != 0600 || before.Uid != 0 || before.Nlink != 1 || before.Size < 1 || before.Size > limit {
		t.Fatal("invalid private linked fixture file")
	}
	raw, err := io.ReadAll(io.LimitReader(h, limit+1))
	if err != nil || len(raw) > int(limit) || unix.Fstat(fd, &after) != nil ||
		before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid ||
		before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size ||
		before.Mtim != after.Mtim || before.Ctim != after.Ctim || int64(len(raw)) != after.Size {
		clear(raw)
		t.Fatal("private linked fixture changed while reading")
	}
	return raw
}

func linkedFixtureRoot(t *testing.T) string {
	t.Helper()
	path := os.Getenv("APADANA_WG_NATIVE_FIXTURE_FILE")
	root := filepath.Dir(filepath.Dir(path))
	if !linkedFixtureRootPattern.MatchString(root) || filepath.Clean(path) != path || path != filepath.Join(root, "native-private", "fixture.json") {
		t.Fatal("linked test requires the generated native fixture path")
	}
	return root
}

func linkedPostgres(t *testing.T, root string, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	path := os.Getenv("APADANA_NATIVE_TEST_DATABASE_URL_FILE")
	if path != filepath.Join(root, "native-pg-dsn.txt") {
		t.Fatal("linked test DSN must belong to this fixture")
	}
	raw := linkedPrivateFile(t, path, 4096)
	defer clear(raw)
	config, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal("invalid private linked test DSN")
	}
	socket := filepath.Join(root, "pgsocket")
	cc := config.ConnConfig
	if !strings.HasPrefix(cc.Database, "apadana_go_test_native_") || len(cc.Database) <= len("apadana_go_test_native_") || cc.Host != socket || cc.User == "" || cc.Password != "" || cc.TLSConfig != nil {
		t.Fatal("refusing non-fixture database or non-peer connection")
	}
	for _, fallback := range cc.Fallbacks {
		if fallback.Host != socket || fallback.TLSConfig != nil {
			t.Fatal("refusing non-fixture database fallback")
		}
	}
	config.MaxConns, config.MinConns = 4, 0
	config.ConnConfig.ConnectTimeout = 5 * time.Second
	admin, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal("linked test database unavailable")
	}
	t.Cleanup(admin.Close)
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal("synthetic schema identity generation failed")
	}
	schema := "native_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal("cannot create isolated linked test schema")
	}
	copyConfig := config.Copy()
	if copyConfig.ConnConfig.RuntimeParams == nil {
		copyConfig.ConnConfig.RuntimeParams = make(map[string]string)
	}
	copyConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, copyConfig)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE")
		t.Fatal("cannot connect isolated linked test schema")
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("isolated linked schema cleanup failed")
		}
	})
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal("linked test migrations failed")
	}
	return pool
}

func linkedClientKeys(t *testing.T, root string, f kernelFixture) wireguard.ClientKeys {
	t.Helper()
	raw := linkedPrivateFile(t, filepath.Join(root, "native-private", "client.key"), 64)
	defer clear(raw)
	if len(raw) == 45 && raw[44] == '\n' {
		raw = raw[:44]
	}
	if len(raw) != 44 {
		t.Fatal("invalid generated fixture client scalar")
	}
	var decoded [33]byte
	defer clear(decoded[:])
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], raw)
	if err != nil || n != 32 || base64.StdEncoding.EncodeToString(decoded[:32]) != string(raw) {
		t.Fatal("invalid generated fixture scalar encoding")
	}
	keys := wireguard.ClientKeys{PublicKey: f.Peer.PublicKey, PresharedKey: f.PSK}
	copy(keys.PrivateKey[:], decoded[:32])
	if wireguard.ValidateClientKeys(keys) != nil {
		keys.Clear()
		t.Fatal("generated client private/public fixture pair mismatch")
	}
	return keys
}

type linkedSecrets struct {
	store       *postgres.SecretStore
	box         *secretbox.Box
	calls       int
	unavailable bool
}

func (s *linkedSecrets) ResolvePSK(ctx context.Context, c command.Command, ref wireguard.SecretRef) ([32]byte, error) {
	s.calls++
	if s.unavailable {
		return [32]byte{}, ErrSecret
	}
	decoded, err := wireguard.DecodePeerCommand(c)
	if err != nil || decoded.Peer.PresharedKeyRef == nil || *decoded.Peer.PresharedKeyRef != ref {
		return [32]byte{}, ErrSecret
	}
	b := secretbox.Binding{SecretID: ref.ID, NodeID: c.NodeID, ResourceID: c.ResourceID, Generation: c.Generation, CredentialRevision: decoded.Peer.CredentialRevision, Version: ref.Version, Kind: secretbox.KindWireGuardPSK}
	e, err := s.store.Get(ctx, b)
	if err != nil {
		return [32]byte{}, ErrSecret
	}
	p, err := s.box.Open(b, e)
	if err != nil {
		return [32]byte{}, ErrSecret
	}
	return p, nil
}

func linkedProvision(t *testing.T, box *secretbox.Box, keys wireguard.ClientKeys, n int) postgres.WGProvision {
	t.Helper()
	p := postgres.WGProvision{CommandID: fmt.Sprintf("66666666-1111-4111-8111-%012d", n), NodeID: node, ResourceID: resource, InterfaceID: ifaceID, Generation: 1, Revision: 1, CredentialRevision: 1, PublicKey: keys.PublicKey}
	if n != 1 {
		p.ResourceID = fmt.Sprintf("77777777-1111-4111-8111-%012d", n)
	}
	p.PSKBinding = secretbox.Binding{SecretID: fmt.Sprintf("88888888-1111-4111-8111-%012d", n), NodeID: node, ResourceID: p.ResourceID, Generation: 1, CredentialRevision: 1, Version: 1, Kind: secretbox.KindWireGuardPSK}
	p.PrivateBinding = p.PSKBinding
	p.PrivateBinding.SecretID = fmt.Sprintf("99999999-1111-4111-8111-%012d", n)
	p.PrivateBinding.Kind = secretbox.KindWireGuardPrivateKey
	var err error
	p.PSKEnvelope, err = box.Seal(p.PSKBinding, keys.PresharedKey)
	if err != nil {
		t.Fatal("cannot seal synthetic PSK")
	}
	p.PrivateEnvelope, err = box.Seal(p.PrivateBinding, keys.PrivateKey)
	if err != nil {
		t.Fatal("cannot seal synthetic client scalar")
	}
	return p
}

func linkedPut(t *testing.T, ctx context.Context, pool *pgxpool.Pool, s *postgres.WireGuardStore, p postgres.WGProvision) postgres.WGPlacement {
	t.Helper()
	var placement postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { var err error; placement, err = s.ProvisionTx(ctx, tx, p); return err }); err != nil {
		t.Fatal("linked provision transaction failed")
	}
	return placement
}

func linkedClaim(t *testing.T, ctx context.Context, q *postgres.Queue, id string) postgres.Delivery {
	t.Helper()
	deliveries, err := q.Claim(ctx, node, 1, time.Minute)
	if err != nil || len(deliveries) != 1 || deliveries[0].ID != id {
		t.Fatal("linked outbox claim did not match current desired command")
	}
	return deliveries[0]
}

func linkedApply(t *testing.T, ctx context.Context, e *Executor, d postgres.Delivery) journal.Receipt {
	t.Helper()
	receipt, err := e.Apply(ctx, caller(), d.Command)
	if err != nil || receipt.CommandID != d.ID || receipt.NodeID != d.NodeID || receipt.ResourceID != d.ResourceID || receipt.Generation != d.Generation || receipt.Revision != d.Revision || receipt.Operation != d.Operation || !bytes.Equal(receipt.Digest, d.Digest) || receipt.CompletedAt.IsZero() {
		t.Fatal("linked native receipt was not durably verified")
	}
	return receipt
}

func linkedComplete(t *testing.T, ctx context.Context, pool *pgxpool.Pool, s *postgres.WireGuardStore, d postgres.Delivery) postgres.WGPlacement {
	t.Helper()
	var p postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { var err error; p, err = s.CompleteTx(ctx, tx, d); return err }); err != nil {
		t.Fatal("linked receipt and ACK transaction failed")
	}
	return p
}

func linkedCommandState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id, want string) {
	t.Helper()
	var got string
	if err := pool.QueryRow(ctx, `SELECT state FROM sync_commands WHERE id=$1`, id).Scan(&got); err != nil || got != want {
		t.Fatal("linked queue state mismatch")
	}
}

func TestNativeExecutorPostgresProvisionReceiptAndRetirement(t *testing.T) {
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
		t.Fatal("linked placement store unavailable")
	}
	secretStore, err := postgres.NewSecretStore(pool)
	if err != nil {
		t.Fatal("linked secret store unavailable")
	}
	q := postgres.NewQueue(pool)
	var master [32]byte
	if _, err := rand.Read(master[:]); err != nil {
		t.Fatal("synthetic master generation failed")
	}
	box, err := secretbox.New(map[string][32]byte{"abcdefab-cdef-4abc-8def-abcdefabcdef": master}, "abcdefab-cdef-4abc-8def-abcdefabcdef")
	clear(master[:])
	if err != nil {
		t.Fatal("synthetic keyring failed")
	}
	keys := linkedClientKeys(t, root, f)
	defer keys.Clear()
	secondKeys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal("synthetic replacement keys failed")
	}
	defer secondKeys.Clear()
	first, second := linkedProvision(t, box, keys, 1), linkedProvision(t, box, secondKeys, 2)
	iface := postgres.WGInterface{ID: ifaceID, NodeID: node, Pool: f.Pool, ServerAddress: f.ServerAddress, PublicKey: f.Interface.PublicKey, Endpoint: "192.0.2.1:51900", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return wg.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal("linked interface registration failed")
	}
	d := requireKernelTargetAbsent(t, f)
	secondPeer := wgnative.Peer{PublicKey: secondKeys.PublicKey, AddressIPv4: f.Peer.AddressIPv4}
	if o, err := d.Observe(ctx, f.Interface, secondPeer, nil); err != nil || o.Present || o.AddressInUse {
		t.Fatal("replacement fixture peer not initially absent")
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if err := d.Remove(cleanup, f.Interface, secondPeer.PublicKey, allowKernelCleanup); err != nil {
			t.Error("linked replacement peer cleanup failed")
		}
	})
	store, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), node)
	if err != nil {
		t.Fatal("linked journal unavailable")
	}
	native := &countedKernel{real: d}
	secrets := &linkedSecrets{store: secretStore, box: box}
	resolver := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: f.Interface, Pool: f.Pool, ServerAddress: f.ServerAddress}}
	executor, err := New(node, store, resolver, native, &testAuthority{}, secrets)
	if err != nil {
		_ = store.Close()
		t.Fatal("linked native executor unavailable")
	}
	t.Cleanup(func() {
		if err := executor.Close(); err != nil {
			t.Error("linked executor close failed")
		}
		if err := store.Close(); err != nil {
			t.Error("linked journal close failed")
		}
	})

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal("linked rollback transaction unavailable")
	}
	if _, err := wg.ProvisionTx(ctx, tx, first); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("linked rollback provision failed")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("linked rollback failed")
	}
	if _, err := wg.Get(ctx, node, first.ResourceID); !errors.Is(err, postgres.ErrWGNotFound) {
		t.Fatal("rolled-back placement remained")
	}
	if _, err := secretStore.Get(ctx, first.PSKBinding); !errors.Is(err, postgres.ErrSecretNotFound) {
		t.Fatal("rolled-back secret remained")
	}
	if deliveries, err := q.Claim(ctx, node, 1, time.Minute); err != nil || len(deliveries) != 0 || native.mutationStarts != 0 {
		t.Fatal("rolled-back outbox/native effect remained")
	}
	p := linkedPut(t, ctx, pool, wg, first)
	if p.State != "pending" || p.AddressIPv4 != f.Peer.AddressIPv4 {
		t.Fatal("linked initial allocation mismatch")
	}
	for _, v := range []struct {
		binding  secretbox.Binding
		material [32]byte
	}{{first.PSKBinding, keys.PresharedKey}, {first.PrivateBinding, keys.PrivateKey}} {
		envelope, err := secretStore.Get(ctx, v.binding)
		if err != nil {
			t.Fatal("committed bound secret missing")
		}
		plain, err := box.Open(v.binding, envelope)
		equal := plain == v.material
		clear(plain[:])
		clear(v.material[:])
		if err != nil || !equal {
			t.Fatal("committed secret failed exact binding roundtrip")
		}
	}
	delivery := linkedClaim(t, ctx, q, p.Command.ID)
	receipt := linkedApply(t, ctx, executor, delivery)
	if native.mutationStarts != 1 {
		t.Fatal("initial ensure did not make exactly one authorized native mutation")
	}
	if o, err := d.Observe(ctx, f.Interface, f.Peer, &f.PSK); err != nil || !o.Present || !o.Matches {
		t.Fatal("linked native first peer not exact")
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal("linked ACK rollback transaction unavailable")
	}
	if _, err := wg.CompleteTx(ctx, tx, delivery); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("linked ACK rollback update failed")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("linked ACK rollback failed")
	}
	if current, err := wg.Get(ctx, node, p.ResourceID); err != nil || current.State != "pending" {
		t.Fatal("rolled-back ACK changed placement")
	}
	linkedCommandState(t, ctx, pool, delivery.ID, "leased")
	observes, sets := native.observes, native.mutationStarts
	if replay := linkedApply(t, ctx, executor, delivery); !reflect.DeepEqual(replay, receipt) || native.observes != observes || native.mutationStarts != sets {
		t.Fatal("receipt replay repeated native work")
	}
	p = linkedComplete(t, ctx, pool, wg, delivery)
	if p.State != "active" {
		t.Fatal("verified receipt did not activate placement")
	}
	linkedCommandState(t, ctx, pool, delivery.ID, "applied")
	if retry := linkedPut(t, ctx, pool, wg, first); retry.State != "active" || retry.AddressIPv4 != p.AddressIPv4 || retry.Command.ID != p.Command.ID {
		t.Fatal("producer exact retry changed active intent")
	}

	removeID := "66666666-2222-4222-8222-000000000001"
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		p, err = wg.RemoveVersionTx(ctx, tx, node, p.ResourceID, removeID, 1, p.Revision)
		return err
	}); err != nil {
		t.Fatal("linked remove publish failed")
	}
	if p.State != "removing" || p.AddressIPv4 != f.Peer.AddressIPv4 {
		t.Fatal("remove released address before receipt")
	}
	if historical := linkedComplete(t, ctx, pool, wg, delivery); historical.State != "removing" || historical.Command.ID != removeID {
		t.Fatal("historical ensure ACK corrupted newer removal")
	}
	linkedCommandState(t, ctx, pool, removeID, "queued")
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal("retained-IP transaction unavailable")
	}
	reserved, err := wg.ProvisionTx(ctx, tx, second)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("retained-IP allocation failed")
	}
	if reserved.AddressIPv4 == p.AddressIPv4 {
		_ = tx.Rollback(ctx)
		t.Fatal("removing address reused before receipt")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("retained-IP probe rollback failed")
	}
	if _, err := wg.Get(ctx, node, second.ResourceID); !errors.Is(err, postgres.ErrWGNotFound) {
		t.Fatal("rolled-back replacement allocation remained")
	}
	if _, err := secretStore.Get(ctx, second.PSKBinding); !errors.Is(err, postgres.ErrSecretNotFound) {
		t.Fatal("rolled-back replacement secret remained")
	}
	remove := linkedClaim(t, ctx, q, removeID)
	secrets.unavailable = true
	secretCalls := secrets.calls
	removeReceipt := linkedApply(t, ctx, executor, remove)
	if secrets.calls != secretCalls || native.mutationStarts != 2 {
		t.Fatal("remove fetched a secret or repeated a mutation")
	}
	secrets.unavailable = false
	if o, err := d.Observe(ctx, f.Interface, f.Peer, nil); err != nil || o.Present {
		t.Fatal("linked remove not observed")
	}
	if current, err := wg.Get(ctx, node, first.ResourceID); err != nil || current.State != "removing" {
		t.Fatal("address retired without central receipt commit")
	}
	if p = linkedComplete(t, ctx, pool, wg, remove); p.State != "retired" {
		t.Fatal("native remove receipt did not retire address")
	}
	linkedCommandState(t, ctx, pool, remove.ID, "applied")

	replacement := linkedPut(t, ctx, pool, wg, second)
	if replacement.AddressIPv4 != f.Peer.AddressIPv4 {
		t.Fatal("retired address was not safely reused")
	}
	secondDelivery := linkedClaim(t, ctx, q, replacement.Command.ID)
	linkedApply(t, ctx, executor, secondDelivery)
	if replacement = linkedComplete(t, ctx, pool, wg, secondDelivery); replacement.State != "active" || native.mutationStarts != 3 {
		t.Fatal("replacement placement/native state not active")
	}
	observes, sets = native.observes, native.mutationStarts
	if replay := linkedApply(t, ctx, executor, remove); !reflect.DeepEqual(replay, removeReceipt) || native.observes != observes || native.mutationStarts != sets {
		t.Fatal("historical remove replay repeated native work")
	}
	if historical := linkedComplete(t, ctx, pool, wg, remove); historical.State != "retired" {
		t.Fatal("historical remove ACK revived old resource")
	}
	if current, err := wg.Get(ctx, node, second.ResourceID); err != nil || current.State != "active" || current.Command.ID != secondDelivery.ID || current.AddressIPv4 != replacement.AddressIPv4 || current.PublicKey != replacement.PublicKey {
		t.Fatal("historical ACK damaged replacement")
	}
	if o, err := d.Observe(ctx, f.Interface, secondPeer, &secondKeys.PresharedKey); err != nil || !o.Present || !o.Matches {
		t.Fatal("historical removal changed replacement peer")
	}

	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		replacement, err = wg.RemoveVersionTx(ctx, tx, node, replacement.ResourceID, "66666666-2222-4222-8222-000000000002", 1, replacement.Revision)
		return err
	}); err != nil {
		t.Fatal("replacement retirement publish failed")
	}
	last := linkedClaim(t, ctx, q, replacement.Command.ID)
	linkedApply(t, ctx, executor, last)
	if final := linkedComplete(t, ctx, pool, wg, last); final.State != "retired" || native.mutationStarts != 4 {
		t.Fatal("replacement retirement incomplete")
	}
	if observation, err := d.Observe(ctx, f.Interface, secondPeer, nil); err != nil || observation.Present {
		t.Fatal("replacement native peer survived retirement")
	}
	if pending, err := q.Claim(ctx, node, 1, time.Minute); err != nil || len(pending) != 0 {
		t.Fatal("linked outbox did not drain")
	}
	var retainedSecrets int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM protocol_secrets`).Scan(&retainedSecrets); err != nil || retainedSecrets != 4 {
		t.Fatal("secret tombstones missing or rollback leaked records")
	}
	t.Log("linked PG/native flow: provision+secret rollback, native receipt replay, atomic ACK rollback/recovery, retained-IP remove, retirement/reuse and historical ACK replay verified; authorized native mutations=4")
}
