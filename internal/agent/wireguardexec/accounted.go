package wireguardexec

import (
	"context"
	"errors"
	"math"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func (e *Executor) ApplyAccounted(ctx context.Context, caller VerifiedCaller, incoming command.Command, binding journal.CounterBinding) (journal.Receipt, error) {
	return e.apply(ctx, caller, incoming, &binding, false, false)
}

func (e *Executor) ApplyAccountedRecovery(ctx context.Context, caller VerifiedCaller, incoming command.Command, binding journal.CounterBinding) (journal.Receipt, error) {
	return e.apply(ctx, caller, incoming, &binding, true, false)
}

func (e *Executor) ApplyAccountedRestore(ctx context.Context, caller VerifiedCaller, incoming command.Command, binding journal.CounterBinding) (journal.Receipt, error) {
	return e.apply(ctx, caller, incoming, &binding, false, true)
}

func validAccountedBinding(b journal.CounterBinding, c command.Command) bool {
	return b.NodeID == c.NodeID && b.ResourceID == c.ResourceID && b.Generation == c.Generation && b.Protocol == "wireguard" && command.ValidID(b.Lifetime) && command.ValidID(b.UserID)
}

func (e *Executor) accountedReplay(ctx context.Context, c command.Command, stamp [32]byte, b journal.CounterBinding) error {
	terminal, err := e.journal.CheckCounterCommand(ctx, c, stamp, b)
	if err != nil {
		return samplingStorageError(err)
	}
	if c.Operation == "remove" && !terminal {
		return journal.ErrConflict
	}
	return nil
}

func (e *Executor) accountedPrepare(ctx context.Context, c command.Command, stamp [32]byte, b journal.CounterBinding, iface wgnative.Interface, key [32]byte, present bool) error {
	terminal, err := e.journal.CheckCounterBinding(ctx, b)
	if c.Operation == "ensure" {
		if err != nil && !errors.Is(err, journal.ErrCounterMissing) {
			return samplingStorageError(err)
		}
		if errors.Is(err, journal.ErrCounterMissing) && present {
			return journal.ErrCounterMissing
		}
		if err == nil && terminal {
			return accounting.ErrClosed
		}

		err = e.journal.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1})
		if err != nil {
			return samplingStorageError(err)
		}
		if err := e.journal.BindCounterCommand(ctx, c, stamp, b); err != nil {
			return samplingStorageError(err)
		}
		return nil
	}
	if errors.Is(err, journal.ErrCounterMissing) && !present {
		if err = e.journal.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}); err != nil {
			return samplingStorageError(err)
		}
		err = nil
	}
	if err != nil {
		return samplingStorageError(err)
	}
	if err := e.journal.BindCounterCommand(ctx, c, stamp, b); err != nil {
		return samplingStorageError(err)
	}
	if !present {
		return nil
	}
	if terminal {
		return accounting.ErrClosed
	}
	reader, ok := e.native.(nativeCounterReader)
	if !ok {
		return ErrNative
	}
	values, err := e.continuousCounters(ctx, reader, iface, map[[32]byte]string{key: b.Lifetime})
	if err != nil {
		return samplingError(err, ErrNative)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	point, err := accountedPoint(values, key, b.Lifetime)
	if err != nil {
		return err
	}

	var recordErr error
	if e.policy != nil {

		now, clockErr := e.policy.authority.ObservationTime(ctx)
		if clockErr != nil {
			return ErrDenied
		}
		recordErr = e.journal.RecordCounterBatchObserved(ctx, []journal.CounterPoint{point}, now.Unix())
	} else {
		recordErr = e.journal.RecordCounterBatch(ctx, []journal.CounterPoint{point})
	}
	if recordErr != nil {
		if errors.Is(recordErr, accounting.ErrRegression) {
			return nil
		}
		return samplingStorageError(recordErr)
	}
	return nil
}

func accountedPoint(values []wgnative.PeerCounters, key [32]byte, lifetime string) (journal.CounterPoint, error) {
	if len(values) > wireguard.MaxPeersPerInterface {
		return journal.CounterPoint{}, ErrNative
	}
	seen := make(map[[32]byte]bool, len(values))
	var point journal.CounterPoint
	found := false
	for _, v := range values {
		if v.PublicKey == ([32]byte{}) || seen[v.PublicKey] || v.ReceiveBytes > math.MaxInt64 || v.TransmitBytes > math.MaxInt64 || !validSampleHandshake(v.LastHandshake) {
			return journal.CounterPoint{}, ErrNative
		}
		seen[v.PublicKey] = true
		if v.PublicKey == key {
			found = true
			point = journal.CounterPoint{Lifetime: lifetime, UploadBytes: int64(v.ReceiveBytes), DownloadBytes: int64(v.TransmitBytes)}
		}
	}
	if !found {
		return journal.CounterPoint{}, ErrNative
	}
	return point, nil
}
