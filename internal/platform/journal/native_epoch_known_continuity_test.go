package journal

import (
	"context"
	"reflect"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func knownContinuityJournal(t *testing.T, started bool) (*Store, wireguard.DecodedCommand, CounterBinding, [32]byte) {
	t.Helper()
	s, old, binding, epoch := nativeEpochFixture(t, false)
	ctx := context.Background()
	point := []CounterPoint{{Lifetime: binding.Lifetime, UploadBytes: 120, DownloadBytes: 230}}
	var err error
	if started {
		err = s.RecordCounterBatchObserved(ctx, point, 1000)
	} else {

		err = s.RecordCounterBatch(ctx, point)
	}
	if err != nil {
		t.Fatal("preboot observed bytes unavailable")
	}
	flight, err := s.PendingCounterBatch(ctx, 1)
	if err != nil || len(flight) != 1 {
		t.Fatal("preboot frozen flight unavailable")
	}
	recordNativeLoss(t, s, epoch)
	loss, err := s.PendingEpochLossBatch(ctx, 4)
	if err != nil || len(loss) != 1 || loss[0].Tail != "unknown" {
		t.Fatal("immutable unknown-tail evidence unavailable")
	}
	_, digest, err := wgepoch.CanonicalLoss(loss[0])
	if err != nil {
		t.Fatal("canonical loss unavailable")
	}
	if loss[0].Resource.Counter == nil || loss[0].Resource.Counter.Latest.Terminal || loss[0].Resource.Counter.FrozenFlight == nil || *loss[0].Resource.Counter.FrozenFlight != flight[0].Sample {
		t.Fatal("loss fabricated final bytes or changed the frozen old flight")
	}
	if targets, err := s.CounterTargets(ctx, epoch.InterfaceID); err != nil || len(targets) != 0 {
		t.Fatal("lost lifetime still selected for fresh native observation")
	}
	nextEpoch := epoch
	nextEpoch.EpochID, nextEpoch.BootID = "16161616-1616-4616-8616-161616161616", nativeNextBoot
	nextEpoch.InterfaceIndex++
	if err := s.BindNativeEpoch(ctx, nextEpoch); err != nil {
		t.Fatal("synthetic empty owned new-boot binding unavailable")
	}
	header := old.Envelope
	header.ID, header.Generation, header.Revision, header.Payload = "17171717-1717-4717-8717-171717171717", old.Envelope.Generation+1, 1, nil
	spec := old.Policy.Spec()
	spec.Generation, spec.Revision, spec.Lifetime = header.Generation, spec.Revision+1, header.ID
	spec.KnownSpentUpload, spec.KnownSpentDownload = 20, 30
	if started {
		spec.FirstObservedUnix, spec.DeadlineUnix = 1000, 1000+spec.FirstObservedDays*86400
	}
	policy, err := wgpolicy.New(spec)
	if err != nil {
		t.Fatal("new lifetime known-floor policy unavailable")
	}
	fresh, err := wireguard.NewPeerCommandV2(header, old.Peer, "peer", policy)
	if err != nil {
		t.Fatal("new generation canonical command unavailable")
	}
	requirePeerReserved(t, s, fresh.Envelope)
	current := binding
	current.Lifetime, current.Generation = header.ID, header.Generation
	if s.RegisterCounter(ctx, current, accounting.Sample{Lifetime: current.Lifetime, Sequence: 1}) != nil || s.BindCounterCommand(ctx, fresh.Envelope, peerIdentity, current) != nil {
		t.Fatal("new native instance's zero baseline unavailable")
	}
	if _, err := s.RegisterPolicy(ctx, fresh.Envelope, peerIdentity, current, policy); err != nil {
		t.Fatal("known totals/meter did not survive new epoch registration")
	}
	requirePeerComplete(t, s, fresh.Envelope)

	if err := s.AcknowledgeCounterBatch(ctx, []accounting.Sample{flight[0].Sample}); err != nil {
		t.Fatal("old frozen sample could not be genuinely acknowledged")
	}
	return s, fresh, current, digest
}

func TestNativeEpochKnownContinuityFirstWaitsForNewLifetimePositive(t *testing.T) {
	s, fresh, binding, digest := knownContinuityJournal(t, false)
	ctx := context.Background()
	zero := CounterPoint{Lifetime: binding.Lifetime}
	if err := s.RecordCounterBatchObserved(ctx, []CounterPoint{zero}, 2000); err != nil {
		t.Fatal("new lifetime zero sample rejected")
	}
	before, err := s.ReadPolicy(ctx, fresh.Envelope.ResourceID, fresh.Envelope.Generation)
	if err != nil || before.FirstObservedUnix != 0 || before.EffectiveDeadlineUnix != 0 {
		t.Fatal("old positive totals or recovery time invented a first-use timestamp")
	}
	if first, err := s.PendingFirstUseBatch(ctx, 32); err != nil || len(first) != 0 {
		t.Fatal("old lost traffic manufactured a new first-use event")
	}
	if err := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: binding.Lifetime, UploadBytes: 7, DownloadBytes: 11}}, 2100); err != nil {
		t.Fatal("genuine synthetic postboot positive observation rejected")
	}
	after, err := s.ReadPolicy(ctx, fresh.Envelope.ResourceID, fresh.Envelope.Generation)
	if err != nil || after.FirstObservedUnix != 2100 || after.EffectiveDeadlineUnix != 2100+86400 {
		t.Fatal("first known observation did not use the new lifetime's safe time")
	}
	first, err := s.PendingFirstUseBatch(ctx, 32)
	if err != nil || len(first) != 1 || first[0].Lifetime != binding.Lifetime || first[0].ObservedUnix != 2100 || first[0].Sample.UploadBytes != 7 || first[0].Sample.DownloadBytes != 11 {
		t.Fatal("first-use causal event does not bind the genuine new sample")
	}
	total, err := s.ReadObservedTotal(ctx, binding.UserID, fresh.Policy.Spec().MeterEpoch)
	if err != nil || total.UploadBytes != 27 || total.DownloadBytes != 41 {
		t.Fatal("new baseline reset or double-counted durable old usage")
	}
	loss, err := s.PendingEpochLossBatch(ctx, 4)
	if err != nil || len(loss) != 1 || loss[0].Resource.FirstObservedUnix != 0 {
		t.Fatal("new first observation rewrote historical uncertainty")
	}
	_, afterDigest, err := wgepoch.CanonicalLoss(loss[0])
	if err != nil || afterDigest != digest {
		t.Fatal("historical unknown-tail capsule changed after first known use")
	}
}

func TestNativeEpochKnownContinuityPreservesRecordedFirstAndDeadline(t *testing.T) {
	s, fresh, binding, digest := knownContinuityJournal(t, true)
	ctx := context.Background()
	beforeEvents, err := s.PendingFirstUseBatch(ctx, 32)
	if err != nil || len(beforeEvents) != 1 || beforeEvents[0].ObservedUnix != 1000 {
		t.Fatal("preboot causal first-use event unavailable")
	}
	if err := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: binding.Lifetime, UploadBytes: 7, DownloadBytes: 11}}, 9000); err != nil {
		t.Fatal("genuine new-epoch bytes rejected")
	}
	policy, err := s.ReadPolicy(ctx, fresh.Envelope.ResourceID, fresh.Envelope.Generation)
	if err != nil || policy.FirstObservedUnix != 1000 || policy.EffectiveDeadlineUnix != 1000+86400 {
		t.Fatal("restart/recovery extended recorded first-use expiry")
	}
	afterEvents, err := s.PendingFirstUseBatch(ctx, 32)
	if err != nil || !reflect.DeepEqual(beforeEvents, afterEvents) {
		t.Fatal("new epoch replaced or duplicated the original causal first event")
	}
	total, err := s.ReadObservedTotal(ctx, binding.UserID, fresh.Policy.Spec().MeterEpoch)
	if err != nil || total.UploadBytes != 27 || total.DownloadBytes != 41 {
		t.Fatal("preserved first-use path reset cumulative known counters")
	}
	loss, err := s.PendingEpochLossBatch(ctx, 4)
	if err != nil || len(loss) != 1 {
		t.Fatal("preboot loss audit disappeared")
	}
	_, afterDigest, err := wgepoch.CanonicalLoss(loss[0])
	if err != nil || afterDigest != digest {
		t.Fatal("recorded first/new sample mutated old loss history")
	}
}
