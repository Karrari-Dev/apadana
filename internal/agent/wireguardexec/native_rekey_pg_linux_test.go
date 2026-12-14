//go:build linux

package wireguardexec

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

func TestNativeExecutorPostgresRekeyIdentityAndTransfer(t *testing.T) {
	if os.Getenv("APADANA_NATIVE_TEST_DATABASE_URL_FILE") == "" {
		t.Skip("NOT_RUN: explicit private native PostgreSQL fixture required")
	}
	f := requireKernelFixture(t)
	defer clear(f.PSK[:])
	if f.ClientNamespace != "apdgo-client" {
		t.Fatal("rekey requires the exact isolated synthetic client namespace")
	}
	root := linkedFixtureRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	t.Cleanup(cancel)
	pool := linkedPostgres(t, root, ctx)
	wg, err := postgres.NewWireGuardStore(pool)
	if err != nil {
		t.Fatal("rekey placement store unavailable")
	}
	secretStore, err := postgres.NewSecretStore(pool)
	if err != nil {
		t.Fatal("rekey secret store unavailable")
	}
	q := postgres.NewQueue(pool)
	var master [32]byte
	if _, err := rand.Read(master[:]); err != nil {
		t.Fatal("synthetic rekey keyring entropy failed")
	}
	const keyID = "abcdefab-cdef-4abc-8def-abcdefabcdef"
	box, err := secretbox.New(map[string][32]byte{keyID: master}, keyID)
	clear(master[:])
	if err != nil {
		t.Fatal("synthetic rekey keyring unavailable")
	}
	oldKeys := linkedClientKeys(t, root, f)
	defer oldKeys.Clear()
	newKeys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal("synthetic new client entropy failed")
	}
	defer newKeys.Clear()
	if newKeys.PrivateKey == oldKeys.PrivateKey || newKeys.PublicKey == oldKeys.PublicKey || newKeys.PresharedKey == oldKeys.PresharedKey {
		t.Fatal("rekey generated an unchanged client identity")
	}
	first := linkedProvision(t, box, oldKeys, 1)
	iface := postgres.WGInterface{ID: ifaceID, NodeID: node, Pool: f.Pool, ServerAddress: f.ServerAddress, PublicKey: f.Interface.PublicKey, Endpoint: "192.0.2.1:51900", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return wg.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal("rekey trusted interface registration failed")
	}
	driver := requireKernelTargetAbsent(t, f)
	newFixture := f
	newFixture.Peer.PublicKey = newKeys.PublicKey
	newFixture.PSK = newKeys.PresharedKey
	defer clear(newFixture.PSK[:])
	if observed, err := driver.Observe(ctx, f.Interface, newFixture.Peer, nil); err != nil || observed.Present {
		t.Fatal("new synthetic key must initially be absent")
	}

	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if err := driver.Remove(cleanup, f.Interface, newFixture.Peer.PublicKey, allowKernelCleanup); err != nil {
			t.Error("new rekey fixture peer cleanup failed")
		}
	})
	store, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal"), node)
	if err != nil {
		t.Fatal("rekey durable journal unavailable")
	}
	native := &countedKernel{real: driver}
	secrets := &linkedSecrets{store: secretStore, box: box}
	resolver := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: f.Interface, Pool: f.Pool, ServerAddress: f.ServerAddress}}
	executor, err := New(node, store, resolver, native, &testAuthority{}, secrets)
	if err != nil {
		_ = store.Close()
		t.Fatal("rekey executor unavailable")
	}
	t.Cleanup(func() {
		if err := executor.Close(); err != nil {
			t.Error("rekey executor close failed")
		}
		if err := store.Close(); err != nil {
			t.Error("rekey journal close failed")
		}
	})
	initial := linkedPut(t, ctx, pool, wg, first)
	initialDelivery := linkedClaim(t, ctx, q, first.CommandID)
	initialReceipt := linkedApply(t, ctx, executor, initialDelivery)
	active := linkedComplete(t, ctx, pool, wg, initialDelivery)
	if initial.State != "pending" || active.State != "active" || active.AddressIPv4 != initial.AddressIPv4 || active.AddressIPv4 != f.Peer.AddressIPv4 || native.ensures != 1 || native.removes != 0 || native.mutationStarts != 1 {
		t.Fatal("rekey initial native activation mismatch")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, &f.PSK); err != nil || !o.Present || !o.Matches {
		t.Fatal("old identity is not exact in kernel")
	}

	const removeID = "66666666-5555-4555-8555-000000000001"
	intent := first
	intent.CommandID = "66666666-5555-4555-8555-000000000002"
	intent.Generation++
	intent.CredentialRevision++
	intent.PublicKey = newKeys.PublicKey
	for _, binding := range []*secretbox.Binding{&intent.PSKBinding, &intent.PrivateBinding} {
		binding.Generation = intent.Generation
		binding.CredentialRevision = intent.CredentialRevision
		binding.Version++
	}
	intent.PSKEnvelope, err = box.Seal(intent.PSKBinding, newKeys.PresharedKey)
	if err != nil {
		t.Fatal("cannot seal synthetic new PSK")
	}
	intent.PrivateEnvelope, err = box.Seal(intent.PrivateBinding, newKeys.PrivateKey)
	if err != nil {
		t.Fatal("cannot seal synthetic new private scalar")
	}
	var removing postgres.WGPlacement
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		removing, err = wg.RekeyTx(ctx, tx, intent, removeID, active.Generation, active.Revision)
		return err
	}); err != nil {
		t.Fatal("rekey parent publication failed")
	}
	if removing.State != "rekey_removing" || removing.Generation != 1 || removing.PublicKey != oldKeys.PublicKey || removing.CredentialRevision != 1 || removing.AddressIPv4 != active.AddressIPv4 || removing.Command.ID != removeID || removing.Command.Operation != "remove" {
		t.Fatal("rekey changed identity before old removal receipt")
	}
	var futureCommands int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sync_commands WHERE id=$1`, intent.CommandID).Scan(&futureCommands); err != nil || futureCommands != 0 {
		t.Fatal("new ensure was published before old native removal")
	}
	oldRemove := linkedClaim(t, ctx, q, removeID)
	secrets.unavailable = true
	secretCalls := secrets.calls
	removeReceipt := linkedApply(t, ctx, executor, oldRemove)
	if secrets.calls != secretCalls || native.ensures != 1 || native.removes != 1 || native.mutationStarts != 2 {
		t.Fatal("old rekey removal fetched a secret or repeated native effect")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, nil); err != nil || o.Present || o.AddressInUse {
		t.Fatal("old identity/address not absent before generation switch")
	}
	pending := linkedComplete(t, ctx, pool, wg, oldRemove)
	if pending.State != "pending" || pending.Generation != 2 || pending.Revision != 1 || pending.CredentialRevision != 2 || pending.PublicKey != newKeys.PublicKey || pending.AddressIPv4 != active.AddressIPv4 || pending.PSKRef.ID != active.PSKRef.ID || pending.PrivateRef.ID != active.PrivateRef.ID || pending.PSKRef.Version != 2 || pending.PrivateRef.Version != 2 || pending.Command.ID != intent.CommandID || pending.Command.Operation != "ensure" {
		t.Fatal("old ACK did not atomically publish the exact new identity")
	}
	secrets.unavailable = false
	newDelivery := linkedClaim(t, ctx, q, intent.CommandID)
	newReceipt := linkedApply(t, ctx, executor, newDelivery)
	rekeyed := linkedComplete(t, ctx, pool, wg, newDelivery)
	if rekeyed.State != "active" || rekeyed.Generation != 2 || native.ensures != 2 || native.removes != 1 || native.mutationStarts != 3 {
		t.Fatal("new rekey identity not activated exactly once")
	}
	if o, err := driver.Observe(ctx, f.Interface, f.Peer, nil); err != nil || o.Present {
		t.Fatal("old public key survived new activation")
	}
	if o, err := driver.Observe(ctx, f.Interface, newFixture.Peer, &newKeys.PresharedKey); err != nil || !o.Present || !o.Matches {
		t.Fatal("new key/IP/PSK is not exact in kernel")
	}
	for _, material := range []struct {
		binding secretbox.Binding
		want    [32]byte
	}{{intent.PSKBinding, newKeys.PresharedKey}, {intent.PrivateBinding, newKeys.PrivateKey}} {
		envelope, err := secretStore.Get(ctx, material.binding)
		if err != nil {
			t.Fatal("new encrypted identity missing")
		}
		plain, openErr := box.Open(material.binding, envelope)
		equal := plain == material.want
		clear(plain[:])
		clear(material.want[:])
		if openErr != nil || !equal {
			t.Fatal("new ciphertext binding did not authenticate expected identity")
		}
	}

	rekeyClientIdentity(t, ctx, root, f, newKeys)
	rekeyTransfer(t, ctx, newFixture)

	observes, ensures, removes, starts, calls := native.observes, native.ensures, native.removes, native.mutationStarts, secrets.calls
	secrets.unavailable = true
	if got := linkedPut(t, ctx, pool, wg, first); got.State != "active" || got.Generation != 2 || got.Command.ID != intent.CommandID {
		t.Fatal("old provision request rolled rekey backward")
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		got, err := wg.RekeyTx(ctx, tx, intent, removeID, active.Generation, active.Revision)
		if err == nil && (got.State != "active" || got.Generation != 2 || got.Command.ID != intent.CommandID) {
			t.Fatal("exact old rekey request changed current identity")
		}
		return err
	}); err != nil {
		t.Fatal("completed rekey exact request replay failed")
	}
	for _, prior := range []struct {
		delivery postgres.Delivery
		receipt  journal.Receipt
	}{{initialDelivery, initialReceipt}, {oldRemove, removeReceipt}, {newDelivery, newReceipt}} {
		if receipt := linkedApply(t, ctx, executor, prior.delivery); !reflect.DeepEqual(receipt, prior.receipt) {
			t.Fatal("historical native receipt replay changed")
		}
		if got := linkedComplete(t, ctx, pool, wg, prior.delivery); got.State != "active" || got.Generation != 2 || got.Command.ID != intent.CommandID {
			t.Fatal("historical ACK rolled new identity backward")
		}
	}
	if native.observes != observes || native.ensures != ensures || native.removes != removes || native.mutationStarts != starts || secrets.calls != calls {
		t.Fatal("historical request/receipt replay reached native or secret work")
	}
	const finalRemoveID = "66666666-5555-4555-8555-000000000003"
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := wg.RemoveVersionTx(ctx, tx, node, rekeyed.ResourceID, finalRemoveID, rekeyed.Generation, rekeyed.Revision)
		return err
	}); err != nil {
		t.Fatal("new identity final remove publication failed")
	}
	finalDelivery := linkedClaim(t, ctx, q, finalRemoveID)
	linkedApply(t, ctx, executor, finalDelivery)
	retired := linkedComplete(t, ctx, pool, wg, finalDelivery)
	if retired.State != "retired" || retired.Generation != 2 || retired.PublicKey != newKeys.PublicKey || native.ensures != 2 || native.removes != 2 || native.mutationStarts != 4 || secrets.calls != calls {
		t.Fatal("rekey final retirement/native mutation counts mismatch")
	}
	if o, err := driver.Observe(ctx, f.Interface, newFixture.Peer, nil); err != nil || o.Present || o.AddressInUse {
		t.Fatal("new identity survived final real native remove")
	}
	var commands, encrypted, operations, claims int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sync_commands),(SELECT count(*) FROM protocol_secrets),(SELECT count(*) FROM wireguard_operations),(SELECT count(*) FROM wireguard_key_claims)`).Scan(&commands, &encrypted, &operations, &claims); err != nil || commands != 4 || encrypted != 4 || operations != 4 || claims != 0 {
		t.Fatal("rekey final queue/encrypted/history/ownership inventory mismatch")
	}
	t.Log("rekey_identity_switched=true same_ip=true native_ensures=2 native_removes=2 native_set_boundaries=4 replay_native_effects=0")
}

func rekeyClientIdentity(t *testing.T, ctx context.Context, root string, f kernelFixture, keys wireguard.ClientKeys) {
	t.Helper()
	defer keys.Clear()
	private := filepath.Join(root, "native-private")

	for _, name := range []string{"client.key", "peer.psk"} {
		raw := linkedPrivateFile(t, filepath.Join(private, name), 64)
		clear(raw)
	}
	configure := func(ctx context.Context, privateKey, psk string) error {
		out, err := runKernelHelper(ctx, "/usr/sbin/ip", []string{"netns", "exec", f.ClientNamespace, "/usr/bin/wg", "set", "apdtc0", "private-key", privateKey, "peer", base64.StdEncoding.EncodeToString(f.Interface.PublicKey[:]), "preshared-key", psk}, []string{"LANG=C", "LC_ALL=C"})
		clear(out)
		return err
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("cannot protect synthetic client replacement directory")
	}
	paths := []string{filepath.Join(dir, "client.key"), filepath.Join(dir, "peer.psk")}
	for i, key := range [][32]byte{keys.PrivateKey, keys.PresharedKey} {
		raw := make([]byte, base64.StdEncoding.EncodedLen(len(key))+1)
		base64.StdEncoding.Encode(raw[:len(raw)-1], key[:])
		raw[len(raw)-1] = '\n'
		file, err := os.OpenFile(paths[i], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			_, err = file.Write(raw)
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
		}
		clear(raw)
		clear(key[:])
		if err != nil {
			t.Fatal("cannot write synthetic replacement client secret")
		}
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if err := configure(cleanup, filepath.Join(private, "client.key"), filepath.Join(private, "peer.psk")); err != nil {
			t.Error("original synthetic client identity restoration failed")
		}
	})
	if err := configure(ctx, paths[0], paths[1]); err != nil {
		t.Fatal("synthetic replacement client configuration failed")
	}
}

func rekeyTransfer(t *testing.T, ctx context.Context, f kernelFixture) {
	t.Helper()
	beforeRX, beforeTX, err := kernelCounter(ctx, f)
	if err != nil {
		t.Fatal("new identity native counters unavailable")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP(f.ServerAddress.AsSlice())})
	if err != nil {
		t.Fatal("cannot listen on isolated rekey server address")
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(30 * time.Second))
	type result struct {
		upload, download string
		received, sent   int64
		err              error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		c, err := listener.AcceptTCP()
		if err != nil {
			r.err = errors.New("isolated rekey accept failed")
			done <- r
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(25 * time.Second))
		h := sha256.New()
		r.received, r.err = io.CopyN(h, c, kernelTransferSize)
		if r.err == nil {
			var extra [1]byte
			if n, err := c.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
				r.err = errors.New("unexpected rekey client transfer length")
			}
		}
		r.upload = fmt.Sprintf("%x", h.Sum(nil))
		if r.err == nil && r.upload != kernelPatternHash(7) {
			r.err = errors.New("rekey upload checksum mismatch")
		}
		if r.err == nil {
			r.sent, r.err = io.CopyN(c, &kernelPattern{remaining: kernelTransferSize, seed: 19}, kernelTransferSize)
			r.download = kernelPatternHash(19)
			_ = c.CloseWrite()
		}
		done <- r
	}()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("rekey client test executable unavailable")
	}
	out, clientErr := runKernelHelper(ctx, "/usr/sbin/ip", []string{"netns", "exec", f.ClientNamespace, binary, "-test.run=^$", "--", "--apd-wg-transfer-client", listener.Addr().String()}, []string{"LANG=C", "LC_ALL=C"})
	defer clear(out)
	if clientErr != nil {
		_ = listener.Close()
	}
	var server result
	select {
	case server = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("isolated rekey transfer did not finish")
	}
	var client kernelTransferResult
	if clientErr != nil || server.err != nil || json.Unmarshal(out, &client) != nil || client.Sent != kernelTransferSize || client.Received != kernelTransferSize || server.sent != kernelTransferSize || server.received != kernelTransferSize || client.UploadSHA256 != server.upload || client.DownloadSHA256 != server.download {
		t.Fatal("new identity transfer bytes/checksum mismatch")
	}
	afterRX, afterTX, err := kernelCounter(ctx, f)
	if err != nil || afterRX < beforeRX || afterTX < beforeTX || afterRX-beforeRX < uint64(kernelTransferSize) || afterTX-beforeTX < uint64(kernelTransferSize) {
		t.Fatal("new identity native transfer directions not verified")
	}
	raw, err := kernelNativeFields(ctx, f, "latest-handshakes")
	if err != nil {
		t.Fatal("new identity handshake observation failed")
	}
	defer clear(raw)
	handshake := int64(0)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 2 && parts[0] == base64.StdEncoding.EncodeToString(f.Peer.PublicKey[:]) {
			handshake, _ = strconv.ParseInt(parts[1], 10, 64)
		}
	}
	if handshake <= 0 {
		t.Fatal("new credential real WireGuard handshake missing")
	}
	t.Logf("rekey_new_credentials_handshake=true application_upload_bytes=%d application_download_bytes=%d upload_sha256=%s download_sha256=%s native_server_rx_delta=%d native_server_tx_delta=%d", server.received, server.sent, server.upload, server.download, afterRX-beforeRX, afterTX-beforeTX)
}
