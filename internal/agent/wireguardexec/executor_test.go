package wireguardexec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const node = "22222222-2222-4222-8222-222222222222"
const resource = "33333333-3333-4333-8333-333333333333"
const ifaceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const refID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

var fixturePSK = [32]byte{7, 8, 9}
var fixturePeerKey = [32]byte{9}

func caller() VerifiedCaller {
	return VerifiedCaller{nodeID: node, subjectID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", verified: true}
}

func intent(t *testing.T, id, revision, generation int, operation string) command.Command {
	t.Helper()
	payload := map[string]any{"kind": wireguard.PeerKind, "interface_id": ifaceID, "public_key": base64.StdEncoding.EncodeToString(fixturePeerKey[:]), "address_ipv4": "10.41.0.2/32", "credential_revision": 1}
	if operation == "ensure" {
		payload["preshared_key_ref"] = map[string]any{"id": refID, "version": 1}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return command.Command{ID: fmt.Sprintf("%08x-1111-4111-8111-111111111111", id), NodeID: node, ResourceID: resource, Generation: int64(generation), Revision: int64(revision), Operation: operation, Payload: body}
}

type testAuthority struct {
	deny, expired, wrongDigest bool
	checkHook                  func() error
	acquired                   chan string
	released                   atomic.Int32
}

func (a *testAuthority) Acquire(_ context.Context, _ VerifiedCaller, c command.Command) (*Permit, error) {
	if a.deny {
		return nil, errors.New("synthetic private authority detail")
	}
	d, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		return nil, err
	}
	p := &Permit{nodeID: node, digest: d.Digest, expires: time.Now().Add(time.Minute), check: func(context.Context) error {
		if a.checkHook != nil {
			return a.checkHook()
		}
		return nil
	}, release: func() { a.released.Add(1) }}
	if a.expired {
		p.expires = time.Now().Add(-time.Second)
	}
	if a.wrongDigest {
		p.digest[0] ^= 0xff
	}
	if a.acquired != nil {
		a.acquired <- c.ID
	}
	return p, nil
}

type testSecrets struct {
	calls       int
	unavailable bool
}

func (s *testSecrets) ResolvePSK(_ context.Context, c command.Command, ref wireguard.SecretRef) ([32]byte, error) {
	s.calls++
	if s.unavailable || c.NodeID != node || ref.ID != refID || ref.Version != 1 {
		return [32]byte{}, errors.New("synthetic secret-store failure")
	}
	return fixturePSK, nil
}

type testResolver struct{ value OwnedInterface }

func (r *testResolver) Resolve(context.Context, string, string) (OwnedInterface, error) {
	return r.value, nil
}

type fakePeer struct {
	peer wgnative.Peer
	psk  [32]byte
}
type testNative struct {
	mu                         sync.Mutex
	peers                      map[[32]byte]fakePeer
	ensures, removes, observes int
	writeError, dropWrite      bool
	observeErrorAfterWrite     bool
	foreignOverlap             bool
	beforeWrite                func()
}

func (n *testNative) Observe(_ context.Context, _ wgnative.Interface, p wgnative.Peer, psk *[32]byte) (wgnative.Observation, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.observes++
	if n.observeErrorAfterWrite && n.ensures > 0 {
		n.observeErrorAfterWrite = false
		return wgnative.Observation{}, errors.New("synthetic read failure")
	}
	actual, present := n.peers[p.PublicKey]
	var stale [32]byte
	staleCount := 0
	for key, other := range n.peers {
		if key == p.PublicKey {
			continue
		}
		if other.peer.AddressIPv4 == p.AddressIPv4 {
			stale = key
			staleCount++
		}
	}
	observed := wgnative.Observation{Present: present, Matches: present && psk != nil && actual.peer == p && actual.psk == *psk, AddressInUse: n.foreignOverlap || staleCount > 0, PeerCount: len(n.peers)}
	if staleCount == 1 {
		observed.StaleKey = stale
	}
	return observed, nil
}
func (n *testNative) Ensure(ctx context.Context, _ wgnative.Interface, p wgnative.Peer, psk [32]byte, guard wgnative.MutationGuard) error {
	if n.beforeWrite != nil {
		n.beforeWrite()
	}
	if guard == nil || guard(ctx) != nil {
		return wgnative.ErrGuardDenied
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ensures++
	if n.writeError {
		return errors.New("synthetic native secret stderr")
	}
	if !n.dropWrite {
		n.peers[p.PublicKey] = fakePeer{p, psk}
	}
	return nil
}
func (n *testNative) Remove(ctx context.Context, _ wgnative.Interface, key [32]byte, guard wgnative.MutationGuard) error {
	if guard == nil || guard(ctx) != nil {
		return wgnative.ErrGuardDenied
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.removes++
	delete(n.peers, key)
	return nil
}

type rig struct {
	executor  *Executor
	store     *journal.Store
	authority *testAuthority
	native    *testNative
	secrets   *testSecrets
	resolver  *testResolver
}

func privateJournalDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newRig(t *testing.T) rig {
	t.Helper()
	store, err := journal.Open(context.Background(), privateJournalDir(t), node)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	a := &testAuthority{}
	n := &testNative{peers: make(map[[32]byte]fakePeer)}
	s := &testSecrets{}
	r := &testResolver{OwnedInterface{ID: ifaceID, NamespaceID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Native: wgnative.Interface{Name: "apdtest0", Index: 99, PublicKey: [32]byte{5}}, Pool: netip.MustParsePrefix("10.41.0.0/24"), ServerAddress: netip.MustParseAddr("10.41.0.1")}}
	e, err := New(node, store, r, n, a, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return rig{e, store, a, n, s, r}
}

func TestEnsureReplayAndUnchangedRevisionDoNotRepeatEffects(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	c := intent(t, 1, 1, 1, "ensure")
	first, err := r.executor.Apply(ctx, caller(), c)
	if err != nil {
		t.Fatal(err)
	}
	r.secrets.unavailable = true
	again, err := r.executor.Apply(ctx, caller(), c)
	if err != nil || again.CommandID != first.CommandID || r.native.ensures != 1 || r.native.observes != 2 || r.secrets.calls != 1 {
		t.Fatalf("replay repeated work or failed: %v", err)
	}
	r.secrets.unavailable = false
	if _, err = r.executor.Apply(ctx, caller(), intent(t, 2, 2, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	if r.native.ensures != 1 || r.native.removes != 0 {
		t.Fatal("unchanged intent mutated native state")
	}
}

func TestRemoveDoesNotRequireSecretAndRetiredGenerationCannotReturn(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.executor.Apply(ctx, caller(), intent(t, 1, 1, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	r.secrets.unavailable = true
	c := intent(t, 2, 2, 1, "remove")
	if _, err := r.executor.Apply(ctx, caller(), c); err != nil {
		t.Fatal(err)
	}
	if r.secrets.calls != 1 || r.native.removes != 1 {
		t.Fatal("remove used secret or did not remove")
	}
	_, err := r.executor.Apply(ctx, caller(), intent(t, 3, 3, 1, "ensure"))
	if !errors.Is(err, journal.ErrPeerRetired) || len(r.native.peers) != 0 {
		t.Fatalf("retired generation returned: %v", err)
	}
}

func TestRecreateThenReplayOldRemoveDoesNotDeleteNewPeer(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	for _, c := range []command.Command{intent(t, 1, 1, 1, "ensure"), intent(t, 2, 2, 1, "remove"), intent(t, 3, 1, 2, "ensure")} {
		if _, err := r.executor.Apply(ctx, caller(), c); err != nil {
			t.Fatal(err)
		}
	}
	before := r.native.observes
	if _, err := r.executor.Apply(ctx, caller(), intent(t, 2, 2, 1, "remove")); err != nil {
		t.Fatal(err)
	}
	if r.native.removes != 1 || len(r.native.peers) != 1 || r.native.observes != before {
		t.Fatal("historical remove affected new generation")
	}
}

func TestNativeFailureStaysPendingAndRetryReconciles(t *testing.T) {
	for _, mode := range []string{"write_error", "verify_read_error", "false_success"} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			c := intent(t, 1, 1, 1, "ensure")
			ctx := context.Background()
			r.native.writeError = mode == "write_error"
			r.native.observeErrorAfterWrite = mode == "verify_read_error"
			r.native.dropWrite = mode == "false_success"
			if receipt, err := r.executor.Apply(ctx, caller(), c); !errors.Is(err, ErrNative) || receipt.CommandID != "" {
				t.Fatalf("unverified effect completed: %v", err)
			}
			view, err := r.store.LookupPeer(ctx, c, identity(node, r.resolver.value))
			if err != nil || view.Reservation == nil || !view.Reservation.NeedsReconcile || view.Reservation.Receipt != nil {
				t.Fatalf("pending lost: %v", err)
			}
			r.native.writeError = false
			r.native.dropWrite = false
			if _, err := r.executor.Apply(ctx, caller(), c); err != nil {
				t.Fatal(err)
			}
			want := 2
			if mode == "verify_read_error" {
				want = 1
			}
			if r.native.ensures != want {
				t.Fatal("recovery repeated already verified native write")
			}
		})
	}
}

func TestForeignPresentAndOverlappingPeerCannotBeAdopted(t *testing.T) {
	for _, mode := range []string{"matching_foreign", "overlap"} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			c := intent(t, 1, 1, 1, "ensure")
			if mode == "matching_foreign" {
				r.native.peers[fixturePeerKey] = fakePeer{wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}, fixturePSK}
			} else {
				r.native.foreignOverlap = true
			}
			if _, err := r.executor.Apply(context.Background(), caller(), c); !errors.Is(err, ErrForeign) {
				t.Fatal(err)
			}
			view, err := r.store.LookupPeer(context.Background(), c, identity(node, r.resolver.value))
			if err != nil || view.Binding != nil || view.Reservation != nil || r.native.ensures != 0 {
				t.Fatal("foreign target was claimed")
			}
		})
	}
}

func TestRetiredLeftoverAddressCanBeReplaced(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.executor.Apply(ctx, caller(), intent(t, 1, 1, 1, "ensure")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.executor.Apply(ctx, caller(), intent(t, 2, 2, 1, "remove")); err != nil {
		t.Fatal(err)
	}
	r.native.peers[fixturePeerKey] = fakePeer{wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.MustParsePrefix("10.41.0.2/32")}, fixturePSK}
	var nextKey [32]byte
	nextKey[0] = 11
	payload := map[string]any{"kind": wireguard.PeerKind, "interface_id": ifaceID, "public_key": base64.StdEncoding.EncodeToString(nextKey[:]), "address_ipv4": "10.41.0.2/32", "credential_revision": 1, "preshared_key_ref": map[string]any{"id": refID, "version": 1}}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	next := command.Command{ID: "00000004-1111-4111-8111-111111111111", NodeID: node, ResourceID: "44444444-4444-4444-8444-444444444444", Generation: 1, Revision: 1, Operation: "ensure", Payload: body}
	if _, err = r.executor.Apply(ctx, caller(), next); err != nil {
		t.Fatal(err)
	}
	if _, still := r.native.peers[fixturePeerKey]; still {
		t.Fatal("retired leftover stayed on the interface")
	}
	if got := r.native.peers[nextKey]; got.peer.AddressIPv4.String() != "10.41.0.2/32" || r.native.removes != 2 {
		t.Fatal("replacement peer was not installed")
	}
}

func TestAuthorityAndInputFailureBeforeNative(t *testing.T) {
	for _, mode := range []string{"zero_caller", "wrong_node", "invalid_payload", "deny", "expired", "wrong_digest"} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			c := intent(t, 1, 1, 1, "ensure")
			who := caller()
			switch mode {
			case "zero_caller":
				who = VerifiedCaller{}
			case "wrong_node":
				c.NodeID = resource
			case "invalid_payload":
				c.Payload = []byte(`{"kind":"invalid"}`)
			case "deny":
				r.authority.deny = true
			case "expired":
				r.authority.expired = true
			case "wrong_digest":
				r.authority.wrongDigest = true
			}
			if receipt, err := r.executor.Apply(context.Background(), who, c); err == nil || receipt.CommandID != "" {
				t.Fatal("invalid authority returned receipt")
			}
			if r.native.observes != 0 || r.native.ensures != 0 || r.native.removes != 0 || r.secrets.calls != 0 {
				t.Fatal("invalid authority reached effect path")
			}
		})
	}
}

func TestRevokeAfterObservationPreventsMutationAndCompletion(t *testing.T) {
	r := newRig(t)
	var checks atomic.Int32
	r.authority.checkHook = func() error {
		if checks.Add(1) >= 3 {
			return errors.New("synthetic authorization deny")
		}
		return nil
	}
	c := intent(t, 1, 1, 1, "ensure")
	if _, err := r.executor.Apply(context.Background(), caller(), c); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if r.native.ensures != 0 || r.authority.released.Load() != 1 {
		t.Fatal("revoked permit mutated or leaked")
	}
	view, err := r.store.LookupPeer(context.Background(), c, identity(node, r.resolver.value))
	if err != nil || view.Reservation != nil {
		t.Fatal("denied command was reserved")
	}
}

func TestGenerationJumpAndInterfaceReplacementDoNotAdvanceOwnership(t *testing.T) {
	for _, mode := range []string{"generation_jump", "interface_replacement"} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			ctx := context.Background()
			if _, err := r.executor.Apply(ctx, caller(), intent(t, 1, 1, 1, "ensure")); err != nil {
				t.Fatal(err)
			}
			c := intent(t, 2, 2, 1, "ensure")
			if mode == "generation_jump" {
				c.Generation = 2
			} else {
				r.resolver.value.Native.PublicKey = [32]byte{6}
			}
			before := r.native.observes
			if _, err := r.executor.Apply(ctx, caller(), c); err == nil {
				t.Fatal("unsafe transition admitted")
			}
			if r.native.observes != before || r.native.ensures != 1 {
				t.Fatal("unsafe transition reached native path")
			}
		})
	}
}

func TestConcurrentEnsureThenRemoveCannotResurrectOldIntent(t *testing.T) {
	r := newRig(t)
	entered := make(chan struct{})
	resume := make(chan struct{})
	var once sync.Once
	r.native.beforeWrite = func() { once.Do(func() { close(entered); <-resume }) }
	r.authority.acquired = make(chan string, 2)
	type outcome struct{ err error }
	oldDone := make(chan outcome, 1)
	removeDone := make(chan outcome, 1)
	old := intent(t, 1, 1, 1, "ensure")
	removal := intent(t, 2, 2, 1, "remove")
	go func() { _, err := r.executor.Apply(context.Background(), caller(), old); oldDone <- outcome{err} }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("ensure did not reach effect")
	}
	<-r.authority.acquired
	go func() {
		_, err := r.executor.Apply(context.Background(), caller(), removal)
		removeDone <- outcome{err}
	}()
	<-r.authority.acquired
	close(resume)
	for _, ch := range []chan outcome{oldDone, removeDone} {
		select {
		case got := <-ch:
			if got.err != nil {
				t.Fatal(got.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("effect lock stalled")
		}
	}
	if len(r.native.peers) != 0 || r.native.ensures != 1 || r.native.removes != 1 {
		t.Fatal("remove failed to fence old effect")
	}
	if _, err := r.executor.Apply(context.Background(), caller(), old); err != nil {
		t.Fatal(err)
	}
	if len(r.native.peers) != 0 || r.native.ensures != 1 {
		t.Fatal("historical ensure resurrected peer")
	}
}

func TestCancellationWhileWaitingForInterfaceDoesNotApply(t *testing.T) {
	r := newRig(t)
	entered := make(chan struct{})
	resume := make(chan struct{})
	var once sync.Once
	r.native.beforeWrite = func() { once.Do(func() { close(entered); <-resume }) }
	r.authority.acquired = make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		_, err := r.executor.Apply(context.Background(), caller(), intent(t, 1, 1, 1, "ensure"))
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first operation not started")
	}
	<-r.authority.acquired
	ctx, cancel := context.WithCancel(context.Background())
	other := intent(t, 2, 1, 1, "ensure")
	other.ResourceID = "44444444-4444-4444-8444-444444444444"
	blocked := make(chan error, 1)
	go func() { _, err := r.executor.Apply(ctx, caller(), other); blocked <- err }()
	<-r.authority.acquired
	cancel()
	select {
	case err := <-blocked:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not interrupt lock wait")
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.native.ensures != 1 {
		t.Fatal("cancelled operation mutated native state")
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	if _, err := New(node, nil, nil, nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	var e *Executor
	if _, err := e.Apply(context.Background(), VerifiedCaller{}, command.Command{}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}
