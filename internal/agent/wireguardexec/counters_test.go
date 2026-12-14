package wireguardexec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

type samplingNative struct {
	*testNative
	values []wgnative.PeerCounters
	err    error
	reads  atomic.Int32
	hook   func(context.Context)
}

func (n *samplingNative) ReadCounters(ctx context.Context, _ wgnative.Interface) ([]wgnative.PeerCounters, error) {
	n.reads.Add(1)
	if n.hook != nil {
		n.hook(ctx)
	}
	return append([]wgnative.PeerCounters(nil), n.values...), n.err
}

func samplingFixture(t *testing.T, count int) (rig, *samplingNative, []journal.CounterBinding) {
	t.Helper()
	r := newRig(t)
	r.resolver.value.Pool = netip.MustParsePrefix("10.41.0.0/16")
	n := &samplingNative{testNative: r.native}
	r.executor.native = n
	bindings := make([]journal.CounterBinding, 0, count)
	ctx := context.Background()
	stamp := identity(node, r.resolver.value)
	for i := range count {
		c := intent(t, 100+i, 1, 1, "ensure")
		c.ResourceID = fmt.Sprintf("10000000-1111-4111-8111-%012d", i)
		key := [32]byte{9, byte(i), byte(i >> 8)}
		var payload map[string]any
		if json.Unmarshal(c.Payload, &payload) != nil {
			t.Fatal("fixture payload")
		}
		payload["public_key"] = base64.StdEncoding.EncodeToString(key[:])
		payload["address_ipv4"] = netip.AddrFrom4([4]byte{10, 41, byte((i + 2) >> 8), byte(i + 2)}).String() + "/32"
		c.Payload, _ = json.Marshal(payload)
		if _, err := r.store.ReservePeer(ctx, c, stamp); err != nil {
			t.Fatal("reserve synthetic owner")
		}
		if _, err := r.store.CompletePeer(ctx, c, stamp); err != nil {
			t.Fatal("complete synthetic owner")
		}
		b := journal.CounterBinding{Lifetime: fmt.Sprintf("20000000-1111-4111-8111-%012d", i), NodeID: node, UserID: caller().subjectID, ResourceID: c.ResourceID, Generation: 1, Protocol: "wireguard"}
		if err := r.store.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}); err != nil {
			t.Fatal("register explicit observed baseline")
		}
		bindings = append(bindings, b)
		n.values = append(n.values, wgnative.PeerCounters{PublicKey: key, ReceiveBytes: 150, TransmitBytes: 280})
	}
	return r, n, bindings
}

func TestSamplingRecordsOnlyExplicitOwnedCounters(t *testing.T) {
	r, n, bindings := samplingFixture(t, 1)
	r.authority.deny = true
	r.authority.expired = true
	r.secrets.unavailable = true
	n.values = append(n.values, wgnative.PeerCounters{PublicKey: [32]byte{77}, ReceiveBytes: 500, TransmitBytes: 600})
	got, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if err != nil || got != (CounterResult{KnownPeers: 1, Recorded: 1, UnmanagedPeers: 1}) || n.reads.Load() != 1 {
		t.Fatal("wrong ownership sampling counts")
	}
	frames, err := r.store.PendingCounterBatch(context.Background(), 256)
	if err != nil || len(frames) != 1 || frames[0].Binding != bindings[0] || frames[0].Sample.UploadBytes != 150 || frames[0].Sample.DownloadBytes != 280 || frames[0].Sample.Sequence != 2 {
		t.Fatal("RX/TX or native baseline mapping wrong")
	}
	if _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); err != nil {
		t.Fatal("unchanged repeat")
	}
	again, err := r.store.PendingCounterBatch(context.Background(), 256)
	if err != nil || len(again) != 1 || again[0] != frames[0] || n.reads.Load() != 2 {
		t.Fatal("unchanged sampling changed frozen sequence")
	}
}

func TestSamplingSkipsARemovedPeerAndKeepsTheRest(t *testing.T) {
	r, n, bindings := samplingFixture(t, 2)
	n.values = n.values[1:]
	got, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if err != nil || got.KnownPeers != 2 || got.Recorded != 1 || got.UnmanagedPeers != 0 {
		t.Fatal("a removed peer stopped the other sample")
	}
	frames, err := r.store.PendingCounterBatch(context.Background(), 256)
	if err != nil || len(frames) != 1 || frames[0].Binding != bindings[1] {
		t.Fatal("the remaining peer was not recorded")
	}
	n.values = nil
	got, err = r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if err != nil || got.Recorded != 0 || got.UnmanagedPeers != 0 {
		t.Fatal("an empty interface stopped sampling")
	}
	frames, err = r.store.PendingCounterBatch(context.Background(), 256)
	if err != nil || len(frames) != 1 {
		t.Fatal("an empty interface invented a sample")
	}
}

func TestSamplingLeavesADisconnectedPeerUnbilled(t *testing.T) {
	r, n, _ := samplingFixture(t, 1)
	key := n.values[0].PublicKey
	n.values[0].ReceiveBytes = 180
	n.values[0].TransmitBytes = 300
	PeerBillable = func(got [32]byte) bool { return got != key }
	t.Cleanup(func() { PeerBillable = nil })
	got, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if err != nil || got.KnownPeers != 1 || got.Recorded != 0 || n.reads.Load() != 1 {
		t.Fatal("a disconnected peer was billed")
	}
	frames, err := r.store.PendingCounterBatch(context.Background(), 256)
	if err != nil || len(frames) != 0 {
		t.Fatal("a disconnected peer entered the spool")
	}
	PeerBillable = func([32]byte) bool { return true }
	got, err = r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if err != nil || got.Recorded != 1 {
		t.Fatal("a seated peer was not billed")
	}
	frames, err = r.store.PendingCounterBatch(context.Background(), 256)
	if err != nil || len(frames) != 1 || frames[0].Sample.UploadBytes != 180 || frames[0].Sample.DownloadBytes != 300 || frames[0].Sample.Sequence != 2 {
		t.Fatal("the next seated sample did not keep the counter")
	}
}

func TestSamplingCallerContextAndCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    VerifiedCaller
	}{
		{"zero", VerifiedCaller{}}, {"wrong_node", VerifiedCaller{nodeID: resource, subjectID: caller().subjectID, verified: true}}, {"bad_subject", VerifiedCaller{nodeID: node, subjectID: "bad", verified: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, n, _ := samplingFixture(t, 0)
			if _, err := r.executor.SampleCounters(context.Background(), tc.c, ifaceID); !errors.Is(err, ErrDenied) || n.reads.Load() != 0 {
				t.Fatal("unverified caller reached native")
			}
		})
	}
	t.Run("nil_executor", func(t *testing.T) {
		var e *Executor
		if _, err := e.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, ErrDenied) {
			t.Fatal("nil executor")
		}
	})
	t.Run("nil_context", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 0)
		if _, err := r.executor.SampleCounters(nil, caller(), ifaceID); !errors.Is(err, ErrInvalid) || n.reads.Load() != 0 {
			t.Fatal("nil context")
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := r.executor.SampleCounters(ctx, caller(), ifaceID); !errors.Is(err, context.Canceled) || n.reads.Load() != 0 {
			t.Fatal("cancel ignored")
		}
	})
	t.Run("unsupported_native", func(t *testing.T) {
		r := newRig(t)
		if _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, ErrNative) {
			t.Fatal("unsupported native succeeded")
		}
	})
	t.Run("closed", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 0)
		if err := r.executor.Close(); err != nil {
			t.Fatal("close")
		}
		if _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, ErrClosed) || n.reads.Load() != 0 {
			t.Fatal("closed sampling admitted")
		}
	})
	t.Run("ordinary_capacity", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 0)
		for range cap(r.executor.ordinary) {
			r.executor.ordinary <- struct{}{}
		}
		defer func() {
			for len(r.executor.ordinary) > 0 {
				<-r.executor.ordinary
			}
		}()
		if _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, ErrBusy) || n.reads.Load() != 0 {
			t.Fatal("sampling exceeded low-priority admission")
		}
	})
}

func TestSamplingRejectsNativeOrIdentityFaultBeforeRecording(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(rig, *samplingNative)
	}{
		{"native_error", func(_ rig, n *samplingNative) { n.err = errors.New("synthetic private native error") }},
		{"duplicate", func(_ rig, n *samplingNative) { n.values = append(n.values, n.values[0]) }},
		{"zero_key", func(_ rig, n *samplingNative) { n.values[0].PublicKey = [32]byte{} }},
		{"upload_overflow", func(_ rig, n *samplingNative) { n.values[0].ReceiveBytes = math.MaxInt64 + 1 }},
		{"download_overflow", func(_ rig, n *samplingNative) { n.values[0].TransmitBytes = math.MaxInt64 + 1 }},
		{"negative_handshake", func(_ rig, n *samplingNative) { n.values[0].LastHandshake = time.Unix(-1, 0) }},
		{"epoch_handshake", func(_ rig, n *samplingNative) { n.values[0].LastHandshake = time.Unix(0, 0) }},
		{"fractional_handshake", func(_ rig, n *samplingNative) { n.values[0].LastHandshake = time.Unix(1, 1) }},
		{"oversized_handshake", func(_ rig, n *samplingNative) {
			n.values[0].LastHandshake = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{"interface_stamp", func(r rig, _ *samplingNative) { r.resolver.value.NamespaceID = refID }},
		{"invalid_interface", func(r rig, _ *samplingNative) { r.resolver.value.ID = refID }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, n, _ := samplingFixture(t, 1)
			tc.mutate(r, n)
			result, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
			if err == nil || result.Recorded != 0 {
				t.Fatal("invalid interface inventory recorded")
			}
			frames, e := r.store.PendingCounterBatch(context.Background(), 256)
			if e != nil || len(frames) != 0 {
				t.Fatal("partial interface validation wrote samples")
			}
		})
	}
	t.Run("context_native", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 1)
		n.err = context.DeadlineExceeded
		if _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("native context lost")
		}
	})
}

func TestSamplingMissingRegistrationAndUnmanagedExclusion(t *testing.T) {
	t.Run("unregistered_owned_peer", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 0)
		c := intent(t, 1, 1, 1, "ensure")
		stamp := identity(node, r.resolver.value)
		if _, err := r.store.ReservePeer(context.Background(), c, stamp); err != nil {
			t.Fatal("reserve")
		}
		if _, err := r.store.CompletePeer(context.Background(), c, stamp); err != nil {
			t.Fatal("complete")
		}
		if _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, journal.ErrCounterMissing) || n.reads.Load() != 0 {
			t.Fatal("missing registration hidden")
		}
	})
	t.Run("only_foreign_native", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 0)
		n.values = []wgnative.PeerCounters{{PublicKey: [32]byte{77}, ReceiveBytes: 150, TransmitBytes: 280}}
		result, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
		if err != nil || result != (CounterResult{UnmanagedPeers: 1}) {
			t.Fatal("unmanaged peer billed or hidden")
		}
		frames, e := r.store.PendingCounterBatch(context.Background(), 256)
		if e != nil || len(frames) != 0 {
			t.Fatal("invented lifetime")
		}
	})
	t.Run("retired_owner_not_billed", func(t *testing.T) {
		r, _, bindings := samplingFixture(t, 1)
		c := intent(t, 500, 2, 1, "remove")
		c.ResourceID = bindings[0].ResourceID
		stamp := identity(node, r.resolver.value)
		if _, err := r.store.ReservePeer(context.Background(), c, stamp); err != nil {
			t.Fatal("reserve retirement")
		}
		if _, err := r.store.CompletePeer(context.Background(), c, stamp); err != nil {
			t.Fatal("complete retirement")
		}
		result, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
		if err != nil || result != (CounterResult{UnmanagedPeers: 1}) {
			t.Fatal("retired peer billed")
		}
	})
}

func TestSamplingNativeCapacityAndUpperBounds(t *testing.T) {
	t.Run("too_many_native_rows", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 1)
		n.values = make([]wgnative.PeerCounters, wireguard.MaxPeersPerInterface+1)
		result, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
		if !errors.Is(err, ErrNative) || result.Recorded != 0 {
			t.Fatal("native inventory cap ignored")
		}
	})
	t.Run("exact_supported_limits", func(t *testing.T) {
		r, n, _ := samplingFixture(t, 1)
		n.values[0].ReceiveBytes = math.MaxInt64
		n.values[0].TransmitBytes = math.MaxInt64
		n.values[0].LastHandshake = time.Unix(253402300799, 0)
		result, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
		if err != nil || result.Recorded != 1 {
			t.Fatal("supported exact bounds rejected")
		}
	})
}

func TestSamplingOneReadManyTargetsAndPartialBatchFailure(t *testing.T) {
	r, n, bindings := samplingFixture(t, 257)

	last := bindings[len(bindings)-1]
	if err := r.store.RecordCounterBatch(context.Background(), []journal.CounterPoint{{Lifetime: last.Lifetime, UploadBytes: 1000, DownloadBytes: 2000}}); err != nil {
		t.Fatal("record higher final fixture")
	}
	result, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if !errors.Is(err, accounting.ErrRegression) || result.KnownPeers != 257 || result.Recorded != 256 || n.reads.Load() != 1 {
		t.Fatal("partial batch claimed full success or native read per user")
	}
	frames, e := r.store.PendingCounterBatch(context.Background(), 256)
	if e != nil || len(frames) != 256 {
		t.Fatal("successful first batch was not durable")
	}

	n.values[len(n.values)-1].ReceiveBytes = 1000
	n.values[len(n.values)-1].TransmitBytes = 2000
	result, err = r.executor.SampleCounters(context.Background(), caller(), ifaceID)
	if err != nil || result.Recorded != 257 || n.reads.Load() != 2 {
		t.Fatal("many targets not one-read cycle")
	}
}

func TestSamplingSerializesApplyAndDrainsOnClose(t *testing.T) {
	r, n, _ := samplingFixture(t, 0)
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseRead := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseRead()
	n.hook = func(context.Context) { close(started); <-release }
	sampled := make(chan error, 1)
	go func() { _, err := r.executor.SampleCounters(context.Background(), caller(), ifaceID); sampled <- err }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("sampler did not enter native read")
	}
	r.authority.acquired = make(chan string, 1)
	applied := make(chan error, 1)
	applyCommand := intent(t, 1, 1, 1, "ensure")
	go func() {
		_, err := r.executor.Apply(context.Background(), caller(), applyCommand)
		applied <- err
	}()
	select {
	case <-r.authority.acquired:
	case <-time.After(5 * time.Second):
		t.Fatal("Apply did not acquire fixture permit")
	}
	select {
	case <-applied:
		releaseRead()
		<-sampled
		t.Fatal("Apply escaped sampling interface lock")
	default:
	}
	releaseRead()
	if err := <-sampled; err != nil {
		t.Fatal("sampling")
	}
	if err := <-applied; err != nil {
		t.Fatal("serialized Apply")
	}

	r2, n2, _ := samplingFixture(t, 0)
	started2, release2 := make(chan struct{}), make(chan struct{})
	var releaseOnce2 sync.Once
	releaseRead2 := func() { releaseOnce2.Do(func() { close(release2) }) }
	defer releaseRead2()
	n2.hook = func(context.Context) { close(started2); <-release2 }
	done := make(chan error, 1)
	go func() { _, err := r2.executor.SampleCounters(context.Background(), caller(), ifaceID); done <- err }()
	select {
	case <-started2:
	case <-time.After(5 * time.Second):
		t.Fatal("second sampler did not enter native read")
	}
	closed := make(chan error, 1)
	go func() { closed <- r2.executor.Close() }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		r2.executor.lifecycle.Lock()
		closing := r2.executor.closing
		r2.executor.lifecycle.Unlock()
		if closing {
			break
		}
		if time.Now().After(deadline) {
			releaseRead2()
			<-done
			<-closed
			t.Fatal("close did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := r2.executor.SampleCounters(context.Background(), caller(), ifaceID); !errors.Is(err, ErrClosed) {
		releaseRead2()
		<-done
		<-closed
		t.Fatal("draining admitted work")
	}
	select {
	case <-closed:
		releaseRead2()
		<-done
		t.Fatal("Close released coordinator before sampler stopped")
	default:
	}
	releaseRead2()
	if err := <-done; err != nil {
		t.Fatal("drained sample")
	}
	if err := <-closed; err != nil {
		t.Fatal("close")
	}
}
