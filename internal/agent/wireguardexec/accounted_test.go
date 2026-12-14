package wireguardexec

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
)

type accountedNative struct {
	*testNative
	values            []wgnative.PeerCounters
	readErr           error
	reads             int
	readHook          func()
	beforeRemove      func()
	postRemoveFailure bool
}

func (n *accountedNative) ReadCounters(context.Context, wgnative.Interface) ([]wgnative.PeerCounters, error) {
	n.reads++
	if n.readHook != nil {
		n.readHook()
	}
	return append([]wgnative.PeerCounters(nil), n.values...), n.readErr
}
func (n *accountedNative) Observe(ctx context.Context, i wgnative.Interface, p wgnative.Peer, psk *[32]byte) (wgnative.Observation, error) {
	v, err := n.testNative.Observe(ctx, i, p, psk)
	if n.postRemoveFailure && n.removes > 0 {
		n.postRemoveFailure = false
		return wgnative.Observation{}, errors.New("synthetic lost post-remove observation")
	}
	return v, err
}
func (n *accountedNative) Remove(ctx context.Context, i wgnative.Interface, key [32]byte, guard wgnative.MutationGuard) error {
	if n.beforeRemove != nil {
		n.beforeRemove()
	}
	return n.testNative.Remove(ctx, i, key, guard)
}

func accountedRig(t *testing.T) (rig, *accountedNative, journal.CounterBinding) {
	t.Helper()
	r := newRig(t)
	n := &accountedNative{testNative: r.native, values: []wgnative.PeerCounters{{PublicKey: fixturePeerKey, ReceiveBytes: 120, TransmitBytes: 280}}}
	r.executor.native = n
	b := journal.CounterBinding{Lifetime: "99999999-9999-4999-8999-999999999999", NodeID: node, UserID: caller().subjectID, ResourceID: resource, Generation: 1, Protocol: "wireguard"}
	return r, n, b
}

func TestAccountedEnsureBaselineBeforeEffectAndReplay(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	c := intent(t, 1, 1, 1, "ensure")
	r.native.beforeWrite = func() {
		terminal, err := r.store.CheckCounterBinding(ctx, b)
		if err != nil || terminal {
			t.Fatal("counter not durable before native creation")
		}
		if err := r.store.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}); err != nil {
			t.Fatal("original baseline not zero")
		}
		if terminal, err := r.store.CheckCounterCommand(ctx, c, identity(node, r.resolver.value), b); err != nil || terminal {
			t.Fatal("command epoch association not durable before effect")
		}
	}
	first, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
	if err != nil {
		t.Fatal("accounted ensure")
	}
	if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 100, DownloadBytes: 200}}); err != nil {
		t.Fatal("observed progress")
	}
	frames, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 {
		t.Fatal("pending")
	}
	observes, secrets := n.observes, r.secrets.calls
	r.secrets.unavailable = true
	again, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
	if err != nil || again.CommandID != first.CommandID || n.ensures != 1 || n.observes != observes || n.reads != 0 || r.secrets.calls != secrets {
		t.Fatal("receipt replay repeated native/secret work")
	}
	replayed, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(replayed) != 1 || replayed[0] != frames[0] {
		t.Fatal("receipt replay reset baseline or progress")
	}
}

func TestAccountedCrashAfterEnsureRetainsOriginalCounter(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	c := intent(t, 1, 1, 1, "ensure")
	r.native.observeErrorAfterWrite = true
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); !errors.Is(err, ErrNative) || n.ensures != 1 {
		t.Fatal("synthetic uncertain completion")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || terminal {
		t.Fatal("pre-effect baseline missing")
	}
	if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 50, DownloadBytes: 80}}); err != nil {
		t.Fatal("observed post-crash traffic")
	}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); err != nil || n.ensures != 1 {
		t.Fatal("reconcile repeated native creation")
	}
	frames, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 || frames[0].Sample.UploadBytes != 50 || frames[0].Sample.DownloadBytes != 80 || frames[0].Sample.Sequence != 2 {
		t.Fatal("reconcile rewound usage")
	}
}

func TestAccountedLegacyReceiptOrPresentOwnerCannotInventBaseline(t *testing.T) {
	t.Run("historical_receipt", func(t *testing.T) {
		r, n, b := accountedRig(t)
		c := intent(t, 1, 1, 1, "ensure")
		if _, err := r.executor.Apply(context.Background(), caller(), c); err != nil {
			t.Fatal("legacy fixture ensure")
		}
		observes, secrets := n.observes, r.secrets.calls
		if _, err := r.executor.ApplyAccounted(context.Background(), caller(), c, b); !errors.Is(err, journal.ErrCounterMissing) || n.observes != observes || r.secrets.calls != secrets {
			t.Fatal("historical receipt retroactively registered")
		}
		if _, err := r.store.CheckCounterBinding(context.Background(), b); !errors.Is(err, journal.ErrCounterMissing) {
			t.Fatal("invented zero baseline")
		}
	})
	t.Run("pending_owned_present", func(t *testing.T) {
		r, n, b := accountedRig(t)
		c := intent(t, 1, 1, 1, "ensure")
		stamp := identity(node, r.resolver.value)
		if _, err := r.store.ReservePeer(context.Background(), c, stamp); err != nil {
			t.Fatal("pending fixture")
		}
		n.peers[fixturePeerKey] = fakePeer{wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.PrefixFrom(r.resolver.value.ServerAddress.Next(), 32)}, fixturePSK}
		if _, err := r.executor.ApplyAccounted(context.Background(), caller(), c, b); !errors.Is(err, journal.ErrCounterMissing) {
			t.Fatal("present owned target invented zero baseline")
		}
	})
	t.Run("foreign_matching_peer", func(t *testing.T) {
		r, n, b := accountedRig(t)
		c := intent(t, 1, 1, 1, "ensure")
		peer := wgnative.Peer{PublicKey: fixturePeerKey, AddressIPv4: netip.PrefixFrom(r.resolver.value.ServerAddress.Next(), 32)}
		n.peers[fixturePeerKey] = fakePeer{peer, fixturePSK}
		if _, err := r.executor.ApplyAccounted(context.Background(), caller(), c, b); !errors.Is(err, ErrForeign) || n.ensures != 0 {
			t.Fatal("foreign target adopted")
		}
		if _, err := r.store.CheckCounterBinding(context.Background(), b); !errors.Is(err, journal.ErrCounterMissing) {
			t.Fatal("foreign target registered")
		}
	})
}

func TestAccountedRemovePersistsObservedBytesBeforeNativeAndClosesAtomically(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
		t.Fatal("ensure")
	}
	r.secrets.unavailable = true
	n.beforeRemove = func() {
		frames, err := r.store.PendingCounterBatch(ctx, 1)
		if err != nil || len(frames) != 1 || frames[0].Sample.Terminal || frames[0].Sample.UploadBytes != 120 || frames[0].Sample.DownloadBytes != 280 {
			t.Fatal("observed nonterminal bytes not durable before removal")
		}
	}
	c := intent(t, 2, 2, 1, "remove")
	receipt, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
	if err != nil || n.reads != 1 || n.removes != 1 || r.secrets.calls != 1 {
		t.Fatal("accounted remove with unavailable secrets")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || !terminal {
		t.Fatal("counter not terminal")
	}
	frames, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 {
		t.Fatal("old observed frozen frame")
	}
	if err := r.store.AcknowledgeCounterBatch(ctx, []accounting.Sample{frames[0].Sample}); err != nil {
		t.Fatal("ack old observed frame")
	}
	final, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(final) != 1 || !final[0].Sample.Terminal || final[0].Sample.Sequence != 3 || final[0].Sample.UploadBytes != 120 || final[0].Sample.DownloadBytes != 280 {
		t.Fatal("final cumulative terminal wrong")
	}
	observes := n.observes
	again, err := r.executor.ApplyAccounted(ctx, caller(), c, b)
	if err != nil || again.CommandID != receipt.CommandID || n.reads != 1 || n.removes != 1 || n.observes != observes {
		t.Fatal("remove receipt replay did work")
	}
}

func TestAccountedRemoveUncertainAfterNativeRecoversWithoutResamplingAbsentPeer(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
		t.Fatal("ensure")
	}
	n.postRemoveFailure = true
	c := intent(t, 2, 2, 1, "remove")
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); !errors.Is(err, ErrNative) || n.removes != 1 {
		t.Fatal("synthetic post-remove uncertainty")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || terminal {
		t.Fatal("unverified absence closed lifetime")
	}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); err != nil || n.reads != 1 || n.removes != 1 {
		t.Fatal("absent retry lost last observed sample")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || !terminal {
		t.Fatal("recovered removal not terminal")
	}
}

func TestAccountedRemoveCounterFaultsDoNotRetire(t *testing.T) {
	for _, mode := range []string{"read_error", "missing", "overflow", "duplicate", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			r, n, b := accountedRig(t)
			ctx := context.Background()
			if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
				t.Fatal("ensure")
			}
			switch mode {
			case "read_error":
				n.readErr = errors.New("synthetic private native data")
			case "missing":
				n.values = nil
			case "overflow":
				n.values[0].ReceiveBytes = math.MaxInt64 + 1
			case "duplicate":
				n.values = append(n.values, n.values[0])
			case "unsupported":
				r.executor.native = r.native
			}
			if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "remove"), b); err == nil || n.removes != 0 {
				t.Fatal("failed counter read retired native peer")
			}
			if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || terminal {
				t.Fatal("counter prematurely terminal")
			}
		})
	}
}

func TestAccountedRemoveAfterCounterRegressionStillRemovesWithoutLoweringUsage(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
		t.Fatal("ensure")
	}
	if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 1000, DownloadBytes: 2000}}); err != nil {
		t.Fatal("higher fixture sample")
	}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "remove"), b); err != nil || n.removes != 1 {
		t.Fatal("a lower final counter kept the peer alive", err, n.removes)
	}
	frames, err := r.store.PendingCounterBatch(ctx, 16)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range frames {
		if f.Sample.Lifetime != b.Lifetime {
			continue
		}
		found = true
		if f.Sample.UploadBytes < 1000 || f.Sample.DownloadBytes < 2000 {
			t.Fatal("the lower final counter replaced the recorded usage", f.Sample)
		}
	}
	if !found {
		t.Fatal("the recorded usage was not kept for delivery")
	}
}

func TestAccountedBindingAndCallerValidation(t *testing.T) {
	for _, mode := range []string{"node", "resource", "generation", "user", "lifetime", "protocol", "nilctx", "caller"} {
		t.Run(mode, func(t *testing.T) {
			r, n, b := accountedRig(t)
			ctx := context.Background()
			who := caller()
			switch mode {
			case "node":
				b.NodeID = resource
			case "resource":
				b.ResourceID = ifaceID
			case "generation":
				b.Generation++
			case "user":
				b.UserID = "invalid"
			case "lifetime":
				b.Lifetime = "invalid"
			case "protocol":
				b.Protocol = "openvpn"
			case "nilctx":
				ctx = nil
			case "caller":
				who = VerifiedCaller{}
			}
			if _, err := r.executor.ApplyAccounted(ctx, who, intent(t, 1, 1, 1, "ensure"), b); err == nil || n.ensures != 0 || n.observes != 0 {
				t.Fatal("invalid accounted metadata reached native")
			}
		})
	}
	t.Run("historical_binding_conflict", func(t *testing.T) {
		r, n, b := accountedRig(t)
		c := intent(t, 1, 1, 1, "ensure")
		if _, err := r.executor.ApplyAccounted(context.Background(), caller(), c, b); err != nil {
			t.Fatal("ensure")
		}
		observes := n.observes
		b.UserID = ifaceID
		if _, err := r.executor.ApplyAccounted(context.Background(), caller(), c, b); !errors.Is(err, journal.ErrConflict) || n.observes != observes {
			t.Fatal("historical owner changed")
		}
	})
}

func TestAccountedRemovalRetainsLiveAuthorityChecks(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
		t.Fatal("ensure")
	}
	n.readHook = func() { r.authority.checkHook = func() error { return errors.New("synthetic revoked permit") } }
	c := intent(t, 2, 2, 1, "remove")
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); !errors.Is(err, ErrDenied) || n.removes != 0 {
		t.Fatal("accounted read bypassed mutation authority")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || terminal {
		t.Fatal("denied removal closed lifetime")
	}
	n.readHook = nil
	r.authority.checkHook = nil
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); err != nil || n.removes != 1 {
		t.Fatal("authorized retry")
	}
}

func TestAccountedHistoricalReceiptRejectsDifferentCounterEpoch(t *testing.T) {
	r, n, original := accountedRig(t)
	ctx := context.Background()
	c := intent(t, 1, 1, 1, "ensure")
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, original); err != nil {
		t.Fatal("ensure original epoch")
	}
	if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: original.Lifetime, Terminal: true}}); err != nil {
		t.Fatal("close original synthetic epoch")
	}
	current := original
	current.Lifetime = "77777777-7777-4777-8777-777777777777"
	if err := r.store.RegisterCounter(ctx, current, accounting.Sample{Lifetime: current.Lifetime, Sequence: 1}); err != nil {
		t.Fatal("explicit replacement epoch")
	}
	observes := n.observes
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, current); !errors.Is(err, journal.ErrConflict) {
		t.Fatal("historical receipt accepted a different lifetime")
	}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, original); err != nil || n.observes != observes {
		t.Fatal("original historical binding stopped being read-only replay")
	}
}

func TestRestorePutsARemovedPeerBackWithoutRewindingUsage(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	c := intent(t, 1, 1, 1, "ensure")
	if _, err := r.executor.ApplyAccounted(ctx, caller(), c, b); err != nil {
		t.Fatal("accounted ensure")
	}
	if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 40, DownloadBytes: 70}}); err != nil {
		t.Fatal("observed progress")
	}
	n.mu.Lock()
	delete(n.peers, fixturePeerKey)
	n.mu.Unlock()
	again, err := r.executor.ApplyAccountedRestore(ctx, caller(), c, b)
	if err != nil || again.CommandID == "" || n.ensures != 2 {
		t.Fatal("missing peer was not restored")
	}
	n.mu.Lock()
	_, present := n.peers[fixturePeerKey]
	n.mu.Unlock()
	if !present {
		t.Fatal("restored peer is absent")
	}
	frames, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 || frames[0].Sample.UploadBytes != 40 || frames[0].Sample.DownloadBytes != 70 {
		t.Fatal("restore rewound usage")
	}
	if _, err = r.executor.ApplyAccountedRestore(ctx, caller(), c, b); err != nil || n.ensures != 2 {
		t.Fatal("present peer was rewritten")
	}
}

func TestRemoveKeepsUsageWhenRestoredCountersFell(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 1, 1, 1, "ensure"), b); err != nil {
		t.Fatal("ensure")
	}
	if err := r.store.RecordCounterBatch(ctx, []journal.CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 40, DownloadBytes: 70}}); err != nil {
		t.Fatal("observed progress")
	}
	n.values = []wgnative.PeerCounters{{PublicKey: fixturePeerKey}}
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "remove"), b); err != nil || n.removes != 1 {
		t.Fatal("remove rejected a restarted counter")
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || !terminal {
		t.Fatal("counter stayed open")
	}
	frames, err := r.store.PendingCounterBatch(ctx, 1)
	if err != nil || len(frames) != 1 || frames[0].Sample.UploadBytes != 40 || frames[0].Sample.DownloadBytes != 70 {
		t.Fatal("a restarted counter rewound usage")
	}
}

func TestAccountedRemoveOfNeverAppliedGenerationCompletes(t *testing.T) {
	r, n, b := accountedRig(t)
	ctx := context.Background()
	if _, err := r.executor.ApplyAccounted(ctx, caller(), intent(t, 2, 2, 1, "remove"), b); err != nil || n.removes != 0 {
		t.Fatal("remove of an absent peer without a counter did not complete", err)
	}
	if terminal, err := r.store.CheckCounterBinding(ctx, b); err != nil || !terminal {
		t.Fatal("empty counter was not closed")
	}
}
