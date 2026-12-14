package journal

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/protocols/wireguard"
)

const nativeEpochID = "12121212-1212-4212-8212-121212121212"
const nativeBootID = "13131313-1313-4313-8313-131313131313"
const nativeNextBoot = "14141414-1414-4414-8414-141414141414"
const nativeRecoveryID = "15151515-1515-4515-8515-151515151515"

func nativeEpochValue(t *testing.T) wgepoch.NativeEpoch {
	t.Helper()
	d, e := wireguard.DecodePeerCommand(peerCommand(t))
	if e != nil {
		t.Fatal("synthetic peer unavailable")
	}
	return wgepoch.NativeEpoch{Version: 1, NodeID: testNode, InterfaceID: d.Peer.InterfaceID, EpochID: nativeEpochID, BootID: nativeBootID, InterfaceIndex: 3, InterfaceIdentity: peerIdentity}
}

func nativeEpochFixture(t *testing.T, pending bool) (*Store, wireguard.DecodedCommand, CounterBinding, wgepoch.NativeEpoch) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	epoch := nativeEpochValue(t)
	ctx := context.Background()
	if e := s.BindNativeEpoch(ctx, epoch); e != nil {
		t.Fatal("synthetic empty-ROOT observation registration failed")
	}
	h := peerCommand(t)
	v1, e := wireguard.DecodePeerCommand(h)
	if e != nil {
		t.Fatal("synthetic command unavailable")
	}
	h.Payload = nil
	b := CounterBinding{Lifetime: h.ID, NodeID: testNode, UserID: otherNode, ResourceID: h.ResourceID, Generation: h.Generation, Protocol: "wireguard"}
	p, e := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: b.UserID, NodeID: b.NodeID, ResourceID: b.ResourceID, Generation: b.Generation, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: policyEpoch, ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1})
	if e != nil {
		t.Fatal("synthetic policy unavailable")
	}
	d, e := wireguard.NewPeerCommandV2(h, v1.Peer, "peer", p)
	if e != nil {
		t.Fatal("synthetic V2 command unavailable")
	}
	requirePeerReserved(t, s, d.Envelope)
	if s.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}) != nil || s.BindCounterCommand(ctx, d.Envelope, peerIdentity, b) != nil {
		t.Fatal("original counter association unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, d.Envelope, peerIdentity, b, p); e != nil {
		t.Fatal("original policy unavailable")
	}
	if !pending {
		requirePeerComplete(t, s, d.Envelope)
	}
	return s, d, b, epoch
}

func recordNativeLoss(t *testing.T, s *Store, e wgepoch.NativeEpoch) NativeRecoveryRecord {
	t.Helper()
	v, err := s.ReadNativeRecovery(context.Background(), e.InterfaceID)
	if err != nil {
		t.Fatal("exact recovery snapshot unavailable")
	}
	r, err := s.RecordNativeEpochLoss(context.Background(), NativeEpochLossPlan{RecoveryID: nativeRecoveryID, InterfaceID: e.InterfaceID, OldEpochID: e.EpochID, CurrentBootID: nativeNextBoot, ExpectedDigest: v.Digest})
	if err != nil {
		t.Fatal("loss metadata transaction unavailable")
	}
	return r
}

func TestNativeEpochEmptyBindingReplayAndMismatch(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	e := nativeEpochValue(t)
	ctx := context.Background()
	if s.BindNativeEpoch(ctx, e) != nil {
		t.Fatal("fresh binding rejected")
	}
	var before, after int64
	_ = s.db.QueryRow(`SELECT total_changes()`).Scan(&before)
	if s.BindNativeEpoch(ctx, e) != nil {
		t.Fatal("exact replay rejected")
	}
	_ = s.db.QueryRow(`SELECT total_changes()`).Scan(&after)
	if before != after {
		t.Fatal("exact binding replay rewrote history")
	}
	for _, field := range []string{"boot", "index", "stamp", "epoch"} {
		t.Run(field, func(t *testing.T) {
			x := e
			switch field {
			case "boot":
				x.BootID = nativeNextBoot
			case "index":
				x.InterfaceIndex++
			case "stamp":
				x.InterfaceIdentity[0]++
			case "epoch":
				x.EpochID = nativeRecoveryID
			}
			if !errors.Is(s.BindNativeEpoch(ctx, x), ErrConflict) {
				t.Fatal("unproven native epoch replacement accepted")
			}
		})
	}
}

func TestNativeEpochUnboundLiveHistoryStaysUnknown(t *testing.T) {
	s, d, _ := policyTargetsFixture(t)
	ctx := context.Background()
	e := nativeEpochValue(t)
	v, err := s.ReadNativeRecovery(ctx, d.Peer.InterfaceID)
	if err != nil || v.State != "unknown" || v.Epoch != nil || len(v.Resources) != 1 {
		t.Fatal("legacy current state was guessed")
	}
	if !errors.Is(s.BindNativeEpoch(ctx, e), ErrNativeEpochUnknown) {
		t.Fatal("legacy peer silently assigned current boot")
	}
	if _, err = s.RecordNativeEpochLoss(ctx, NativeEpochLossPlan{RecoveryID: nativeRecoveryID, InterfaceID: e.InterfaceID, OldEpochID: e.EpochID, CurrentBootID: nativeNextBoot, ExpectedDigest: v.Digest}); !errors.Is(err, ErrNativeEpochUnknown) {
		t.Fatal("unproven epoch generated reboot evidence")
	}
}

func TestNativeEpochLossPreservesFlightFirstUseAndNoFakeCompletion(t *testing.T) {
	s, d, b, e := nativeEpochFixture(t, false)
	ctx := context.Background()
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000) != nil {
		t.Fatal("causal observation failed")
	}
	flight, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(flight) != 1 {
		t.Fatal("frozen flight unavailable")
	}
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 140, DownloadBytes: 260}}, 1001) != nil {
		t.Fatal("coalesced sample failed")
	}
	first, err := s.PendingFirstUseBatch(ctx, 1)
	if err != nil || len(first) != 1 {
		t.Fatal("causal event unavailable")
	}
	before, err := s.ReadNativeRecovery(ctx, e.InterfaceID)
	if err != nil || before.State != "bound" || len(before.Resources) != 1 {
		t.Fatal("exact state unavailable")
	}
	r := recordNativeLoss(t, s, e)
	if r.ResourceCount != 1 {
		t.Fatal("loss omitted known owner")
	}
	events, err := s.PendingEpochLossBatch(ctx, 4)
	if err != nil || len(events) != 1 {
		t.Fatal("loss outbox unavailable")
	}
	x := events[0]
	if !reflect.DeepEqual(x.Resource, before.Resources[0]) || x.Tail != "unknown" || x.ResolutionCause() != "" {
		t.Fatal("loss changed known bytes/causal first or invented finalexact")
	}
	if x.Resource.Counter.Latest.Terminal || x.Resource.Counter.Latest.Sequence != 3 || x.Resource.Counter.FrozenFlight == nil || *x.Resource.Counter.FrozenFlight != flight[0].Sample {
		t.Fatal("loss fabricated terminal or rewrote frozen sample")
	}
	if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 141, DownloadBytes: 260}}); err == nil {
		t.Fatal("old lost native epoch still sampled")
	}
	if s.AcknowledgeCounterBatch(ctx, []accounting.Sample{flight[0].Sample}) != nil {
		t.Fatal("loss blocked genuine old ACK")
	}
	latest, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(latest) != 1 || latest[0].Sample.Sequence != 3 || latest[0].Sample.Terminal {
		t.Fatal("known coalesced bytes lost after old flight ACK")
	}
	if s.AcknowledgeCounterBatch(ctx, []accounting.Sample{latest[0].Sample}) != nil {
		t.Fatal("latest known bytes cannot drain")
	}
	if s.AcknowledgeFirstUseBatch(ctx, [][32]byte{firstUseDigest(t, first[0])}) != nil {
		t.Fatal("loss blocked first-use ACK")
	}
	if _, err = s.LookupPeer(ctx, d.Envelope, peerIdentity); err != nil {
		t.Fatal("historical receipt no longer readable")
	}
	remove := peerRemove(t, d.Envelope)
	if _, err := s.ReservePeer(ctx, remove, peerIdentity); err == nil {
		t.Fatal("loss masqueraded as normal removal lifecycle")
	}
	if got, err := s.ReadNativeRecovery(ctx, e.InterfaceID); err != nil || got.State != "lost" || len(got.Resources) != 0 {
		t.Fatal("lost old targets still current")
	}
}

func TestNativeEpochLossCASReplayAndACKAtomicity(t *testing.T) {
	s, _, b, e := nativeEpochFixture(t, true)
	ctx := context.Background()
	v, err := s.ReadNativeRecovery(ctx, e.InterfaceID)
	if err != nil {
		t.Fatal("snapshot unavailable")
	}
	p := NativeEpochLossPlan{RecoveryID: nativeRecoveryID, InterfaceID: e.InterfaceID, OldEpochID: e.EpochID, CurrentBootID: nativeNextBoot, ExpectedDigest: v.Digest}
	p.CurrentBootID = e.BootID
	if _, err = s.RecordNativeEpochLoss(ctx, p); !errors.Is(err, wgepoch.ErrInvalid) {
		t.Fatal("sameboot disappearance relabelled reboot")
	}
	p.CurrentBootID = nativeNextBoot
	if s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 101, DownloadBytes: 200}}) != nil {
		t.Fatal("new known observation failed")
	}
	if _, err = s.RecordNativeEpochLoss(ctx, p); !errors.Is(err, ErrConflict) {
		t.Fatal("stale snapshot accepted")
	}
	v, _ = s.ReadNativeRecovery(ctx, e.InterfaceID)
	p.ExpectedDigest = v.Digest
	r, err := s.RecordNativeEpochLoss(ctx, p)
	if err != nil {
		t.Fatal("actual CAS rejected")
	}
	again, err := s.RecordNativeEpochLoss(ctx, p)
	if err != nil || again != r {
		t.Fatal("lost response replay changed recovery")
	}
	x, err := s.PendingEpochLossBatch(ctx, 4)
	if err != nil || len(x) != 1 || x[0].Resource.Command.State != "pending" || x[0].ResolutionCause() != "first_use_unknown" {
		t.Fatal("pending lifecycle misrepresented")
	}
	_, digest, _ := wgepoch.CanonicalLoss(x[0])
	unknown := digest
	unknown[0] ^= 1
	if s.AcknowledgeEpochLossBatch(ctx, [][32]byte{digest, unknown}) == nil {
		t.Fatal("mixed unknown ACK accepted")
	}
	if got, _ := s.PendingEpochLossBatch(ctx, 4); len(got) != 1 {
		t.Fatal("mixed ACK partially committed")
	}
	if s.AcknowledgeEpochLossBatch(ctx, [][32]byte{digest}) != nil || s.AcknowledgeEpochLossBatch(ctx, [][32]byte{digest}) != nil {
		t.Fatal("durable metadata ACK not idempotent")
	}
	if got, _ := s.PendingEpochLossBatch(ctx, 4); len(got) != 0 {
		t.Fatal("ACK did not drain outbox")
	}
}

func TestNativeEpochLossFencesPendingCompletionAndRebindsFreshOnly(t *testing.T) {
	s, d, b, e := nativeEpochFixture(t, true)
	ctx := context.Background()
	recordNativeLoss(t, s, e)
	if _, err := s.CompletePeer(ctx, d.Envelope, peerIdentity); err == nil {
		t.Fatal("old pending ensure obtained fake receipt")
	}
	if s.RegisterCounter(ctx, CounterBinding{Lifetime: nativeRecoveryID, NodeID: b.NodeID, UserID: b.UserID, ResourceID: b.ResourceID, Generation: b.Generation, Protocol: b.Protocol}, accounting.Sample{Lifetime: nativeRecoveryID, Sequence: 1}) == nil {
		t.Fatal("lost generation accepted new zero counter")
	}
	next := e
	next.EpochID = nativeRecoveryID
	next.BootID = nativeNextBoot
	next.InterfaceIndex++
	if s.BindNativeEpoch(ctx, next) != nil {
		t.Fatal("empty replacement registration unavailable")
	}
	if _, err := s.ReservePeer(ctx, d.Envelope, peerIdentity); err == nil {
		t.Fatal("old generation resurrected after new epoch")
	}
	var dir string
	if s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dir) != nil || s.Close() != nil {
		t.Fatal("private reopen unavailable")
	}
	s = openTest(t, filepath.Dir(dir))
	v, err := s.ReadNativeRecovery(ctx, e.InterfaceID)
	if err != nil || v.Epoch == nil || *v.Epoch != next || v.State != "bound" {
		t.Fatal("reopen lost new native epoch identity")
	}
	if got, err := s.PendingEpochLossBatch(ctx, 4); err != nil || len(got) != 1 {
		t.Fatal("reopen discarded old immutable recovery")
	}
}

func TestNativeEpochValidationCanceledClosedAndNil(t *testing.T) {
	var nilStore *Store
	ctx := context.Background()
	if _, err := nilStore.ReadNativeRecovery(ctx, "bad"); err == nil {
		t.Fatal("nil accepted")
	}
	s := openTest(t, privateTempDir(t))
	e := nativeEpochValue(t)
	c, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.BindNativeEpoch(c, e); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled binding wrote state")
	}
	if _, err := s.ReadNativeRecovery(ctx, "bad"); err == nil {
		t.Fatal("invalid interface accepted")
	}
	if _, err := s.PendingEpochLossBatch(ctx, 5); err == nil {
		t.Fatal("unbounded loss batch accepted")
	}
	if err := s.AcknowledgeEpochLossBatch(ctx, [][32]byte{{1}, {1}}); err == nil {
		t.Fatal("duplicate ACK accepted")
	}
	if s.Close() != nil {
		t.Fatal("close unavailable")
	}
	if err := s.BindNativeEpoch(ctx, e); !errors.Is(err, ErrClosed) {
		t.Fatal("closed store accepted binding")
	}
}
