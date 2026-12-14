package wireguardexec

import (
	"context"
	"errors"
	"log"
	"math"
	"sync/atomic"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

type CounterResult struct{ KnownPeers, Recorded, UnmanagedPeers int }

var PeerBillable func(publicKey [32]byte) bool

type nativeCounterReader interface {
	ReadCounters(context.Context, wgnative.Interface) ([]wgnative.PeerCounters, error)
}

func (e *Executor) SampleCounters(ctx context.Context, caller VerifiedCaller, interfaceID string) (CounterResult, error) {
	var result CounterResult
	if e == nil || !caller.verified || caller.nodeID != e.nodeID || !command.ValidID(caller.subjectID) {
		return result, ErrDenied
	}
	if ctx == nil || !command.ValidID(interfaceID) || e.journal == nil || e.resolver == nil || e.interfaces == nil {
		return result, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	e.lifecycle.Lock()
	if e.closing {
		e.lifecycle.Unlock()
		return result, ErrClosed
	}
	e.inflight.Add(1)
	e.lifecycle.Unlock()
	defer e.inflight.Done()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	leave, err := e.admit(false)
	if err != nil {
		return result, err
	}
	defer leave()
	var stage sampleStages
	stage.start = time.Now()
	defer stage.report()
	reader, ok := e.native.(nativeCounterReader)
	if !ok {
		return result, ErrNative
	}
	iface, err := e.resolver.Resolve(ctx, e.nodeID, interfaceID)
	if err != nil {
		return result, samplingError(err, ErrInvalid)
	}
	if iface.ID != interfaceID || !command.ValidID(iface.NamespaceID) || iface.Native.PublicKey == ([32]byte{}) || iface.Native.Index <= 0 || iface.Native.Name == "" ||
		!iface.Pool.IsValid() || !iface.Pool.Addr().Is4() || iface.Pool != iface.Pool.Masked() || !iface.ServerAddress.Is4() || !iface.Pool.Contains(iface.ServerAddress) {
		return result, ErrInvalid
	}
	stage.mark(&stage.resolve)
	unlock, err := e.interfaces.Acquire(ctx, iface.ID, true)
	if err != nil {
		return result, err
	}
	defer unlock()
	stage.mark(&stage.lock)
	if e.policy != nil {

		if _, err := e.policy.entry(iface); err != nil {
			return result, err
		}
	}
	stage.mark(&stage.pending)
	targets, err := e.journal.CounterTargets(ctx, iface.ID)
	if err != nil {
		return result, samplingStorageError(err)
	}
	result.KnownPeers = len(targets)
	stamp := identity(e.nodeID, iface)
	for _, target := range targets {
		if target.InterfaceIdentity != stamp {
			return result, journal.ErrPeerTargetConflict
		}
	}
	observedAt := time.Now()
	lifetimes := make(map[[32]byte]string, len(targets))
	for _, target := range targets {
		lifetimes[target.PublicKey] = target.Binding.Lifetime
	}
	stage.mark(&stage.targets)
	values, err := e.continuousCounters(ctx, reader, iface.Native, lifetimes)
	stage.mark(&stage.read)
	if err != nil {
		return result, samplingError(err, ErrNative)
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if len(values) > wireguard.MaxPeersPerInterface {
		return result, ErrNative
	}
	byKey := make(map[[32]byte]wgnative.PeerCounters, len(values))
	for _, v := range values {
		if v.PublicKey == ([32]byte{}) || v.ReceiveBytes > math.MaxInt64 || v.TransmitBytes > math.MaxInt64 || !validSampleHandshake(v.LastHandshake) {
			return result, ErrNative
		}
		if _, duplicate := byKey[v.PublicKey]; duplicate {
			return result, ErrNative
		}
		byKey[v.PublicKey] = v
	}
	points := make([]journal.CounterPoint, 0, len(targets))
	seenTargets := 0
	for _, target := range targets {
		v, present := byKey[target.PublicKey]
		if !present {
			continue
		}
		seenTargets++
		if !peerBillable(target.PublicKey) {
			continue
		}

		points = append(points, journal.CounterPoint{Lifetime: target.Binding.Lifetime, UploadBytes: int64(v.ReceiveBytes), DownloadBytes: int64(v.TransmitBytes)})
	}
	result.UnmanagedPeers = len(values) - seenTargets
	var observedUnix int64
	if e.policy != nil {

		if now, err := e.policy.authority.ObservationTime(ctx); err == nil {
			observedUnix = now.Unix()
		}
	}

	for start := 0; start < len(points); start += 256 {
		end := min(start+256, len(points))
		var recordErr error
		if observedUnix > 0 {
			recordErr = e.journal.RecordCounterBatchObserved(ctx, points[start:end], observedUnix)
		} else {
			recordErr = e.journal.RecordCounterBatch(ctx, points[start:end])
		}
		if recordErr != nil {
			return result, samplingStorageError(recordErr)
		}
		result.Recorded += end - start
	}
	stage.mark(&stage.record)
	if e.policy != nil {
		defer stage.mark(&stage.reconcile)
		if err := e.policy.reconcile(ctx, iface, observedAt); err != nil {

			if errors.Is(err, ErrDenied) || errors.Is(err, ErrBusy) {
				return result, ErrBusy
			}
			return result, err
		}
	}
	return result, nil
}

func peerBillable(key [32]byte) bool {
	if PeerBillable == nil {
		return true
	}
	return PeerBillable(key)
}

func validSampleHandshake(v time.Time) bool {
	return v.IsZero() || v.Unix() > 0 && v.Unix() <= 253402300799 && v.Nanosecond() == 0
}

func samplingError(err, fallback error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, wgnative.ErrCanceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, wgnative.ErrTimeout) {
		return context.DeadlineExceeded
	}
	return fallback
}

func samplingStorageError(err error) error {
	for _, known := range []error{accounting.ErrRegression, accounting.ErrClosed, accounting.ErrInvalid, journal.ErrCounterMissing, journal.ErrCounterOverflow} {
		if errors.Is(err, known) {
			return known
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return samplingError(err, ErrStorage)
	}
	return storageError(err)
}

type sampleStages struct {
	start, last                                              time.Time
	resolve, lock, pending, targets, read, record, reconcile time.Duration
}

var slowSampleLogged atomic.Int64

func (s *sampleStages) mark(d *time.Duration) {
	now := time.Now()
	if s.last.IsZero() {
		s.last = s.start
	}
	*d = now.Sub(s.last)
	s.last = now
}

func (s *sampleStages) report() {
	total := time.Since(s.start)
	if total < 1500*time.Millisecond {
		return
	}
	now := time.Now().Unix()
	last := slowSampleLogged.Load()
	if now-last < 10 || !slowSampleLogged.CompareAndSwap(last, now) {
		return
	}
	r := func(d time.Duration) time.Duration { return d.Round(time.Millisecond) }
	log.Printf("wireguard sample slow total=%s resolve=%s lock=%s pending=%s targets=%s read=%s record=%s reconcile=%s", r(total), r(s.resolve), r(s.lock), r(s.pending), r(s.targets), r(s.read), r(s.record), r(s.reconcile))
}
