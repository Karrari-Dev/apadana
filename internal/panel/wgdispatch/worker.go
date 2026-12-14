package wgdispatch

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid   = errors.New("invalid wireguard dispatcher configuration")
	ErrBusy      = errors.New("wireguard dispatcher busy")
	ErrDenied    = errors.New("wireguard dispatch admission denied")
	ErrStorage   = errors.New("wireguard dispatch storage unavailable")
	ErrTransport = errors.New("wireguard dispatch exchange unavailable")
)

const (
	dispatchLeaseTTL = 45 * time.Second
	dispatchDeadline = 30 * time.Second
	dispatchSQLLimit = 5 * time.Second
	dispatchRetry    = 2 * time.Second
	removeQuiet      = 30 * time.Second
)

type WorkerConfig struct {
	Pool              *pgxpool.Pool
	Queue             *postgres.Queue
	WireGuard         *postgres.WireGuardStore
	Box               *secretbox.Box
	Client            *wgipc.Client
	NodeID            string
	Concurrency       int
	OnWireGuardReload func()
}

type Worker struct{ state *workerState }
type workerState struct {
	cfg  WorkerConfig
	busy atomic.Bool
}

type BatchResult struct {
	Claimed, Completed, Deferred, Dead, Inconclusive int
}

func (WorkerConfig) String() string               { return "wgdispatch[redacted]" }
func (WorkerConfig) GoString() string             { return "wgdispatch[redacted]" }
func (c WorkerConfig) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }
func (WorkerConfig) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (Worker) String() string                     { return "wgdispatch[redacted]" }
func (Worker) GoString() string                   { return "wgdispatch[redacted]" }
func (w Worker) Format(s fmt.State, _ rune)       { _, _ = io.WriteString(s, w.String()) }
func (Worker) MarshalJSON() ([]byte, error)       { return []byte(`"[redacted]"`), nil }

func NewWorker(cfg WorkerConfig) (*Worker, error) {
	if cfg.Pool == nil || cfg.Queue == nil || cfg.WireGuard == nil || cfg.Box == nil ||
		cfg.Client == nil || !command.ValidID(cfg.NodeID) || cfg.Concurrency < 1 || cfg.Concurrency > 16 {
		return nil, ErrInvalid
	}
	return &Worker{state: &workerState{cfg: cfg}}, nil
}

type dispatchAdmission struct{ session wgipc.LocalSessionIdentity }

func (s *workerState) admitted(ctx context.Context) (dispatchAdmission, error) {
	id, e := s.cfg.Client.Session(ctx)
	if e != nil || id.NodeID() != s.cfg.NodeID {
		return dispatchAdmission{}, ErrDenied
	}
	return dispatchAdmission{id}, nil
}

func (s *workerState) liveAdmission(ctx context.Context, admission dispatchAdmission) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if current, err := s.admitted(ctx); err == nil && current == admission {
		return nil
	}
	epoch := admission.session.Epoch()
	if epoch == 0 || s.cfg.Client == nil {
		return ErrDenied
	}
	_ = s.cfg.Client.Heartbeat(ctx, epoch)
	if current, err := s.admitted(ctx); err == nil && current == admission {
		return nil
	}
	timer := time.NewTimer(200 * time.Millisecond)
	select {
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	case <-timer.C:
	}
	current, err := s.admitted(ctx)
	if err != nil || current != admission {
		return ErrDenied
	}
	return nil
}

func (s *workerState) requeueStuck(ctx context.Context) error {
	short, cancel := context.WithTimeout(ctx, dispatchSQLLimit)
	defer cancel()
	_, err := s.cfg.Queue.RequeueStuck(short, s.cfg.NodeID, removeQuiet)
	if err != nil {
		return dispatchError(ctx, err, ErrStorage)
	}
	return nil
}

func (w *Worker) RunBatch(ctx context.Context) (BatchResult, error) {
	if w == nil || w.state == nil || ctx == nil {
		return BatchResult{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return BatchResult{}, err
	}
	s := w.state
	if !s.busy.CompareAndSwap(false, true) {
		return BatchResult{}, ErrBusy
	}
	defer s.busy.Store(false)
	admission, err := s.admitted(ctx)
	if err != nil {
		return BatchResult{}, err
	}
	if err = s.requeueStuck(ctx); err != nil {
		return BatchResult{}, err
	}
	claimCtx, cancelClaim := context.WithTimeout(ctx, dispatchSQLLimit)
	deliveries, err := s.cfg.Queue.Claim(claimCtx, s.cfg.NodeID, s.cfg.Concurrency, dispatchLeaseTTL)
	cancelClaim()
	if err != nil {

		return BatchResult{}, dispatchError(ctx, err, ErrStorage)
	}
	result := BatchResult{Claimed: len(deliveries)}
	results := make(chan deliveryOutcome, len(deliveries))
	var joined sync.WaitGroup
	for _, d := range deliveries {
		joined.Add(1)
		go func(d postgres.Delivery) {
			defer joined.Done()
			results <- s.deliver(ctx, admission, d)
		}(d)
	}
	joined.Wait()
	close(results)
	var denied, storage, transport bool
	for outcome := range results {
		switch outcome.kind {
		case deliveryCompleted:
			result.Completed++
		case deliveryDeferred:
			result.Deferred++
		case deliveryDead:
			result.Dead++
		default:
			result.Inconclusive++
		}
		denied = denied || errors.Is(outcome.err, ErrDenied)
		storage = storage || errors.Is(outcome.err, ErrStorage)
		transport = transport || errors.Is(outcome.err, ErrTransport)
	}

	var failures []error
	if denied {
		failures = append(failures, ErrDenied)
	}
	if storage {
		failures = append(failures, ErrStorage)
	}
	if transport {
		failures = append(failures, ErrTransport)
	}
	if err := ctx.Err(); err != nil {
		failures = append(failures, err)
	}
	return result, errors.Join(failures...)
}

type deliveryKind uint8

const (
	deliveryInconclusive deliveryKind = iota
	deliveryCompleted
	deliveryDeferred
	deliveryDead
)

type deliveryOutcome struct {
	kind deliveryKind
	err  error
}

func batchable(d postgres.Delivery) bool {
	return d.Operation == "ensure" && d.Attempts == 1 && !d.RecoveryProofRequired
}

func recoveryApply(d postgres.Delivery) bool {
	return d.RecoveryProofRequired && d.Operation != "remove" && d.Generation == 1 && d.Revision == 1
}

func (s *workerState) deliver(parent context.Context, admission dispatchAdmission, d postgres.Delivery) deliveryOutcome {
	ctx, cancel := context.WithTimeout(parent, dispatchDeadline)
	defer cancel()
	defer clear(d.Payload)
	defer clear(d.Digest)
	current, err := s.admitted(ctx)
	if err != nil || current != admission {
		return s.deferDelivery(ctx, d, "wg_dispatch_denied", ErrDenied)
	}
	material, err := s.material(ctx, d)
	if err != nil {
		if errors.Is(err, postgres.ErrLeaseLost) {
			return deliveryOutcome{kind: deliveryDeferred}
		}
		logDelivery(d, "wg_dispatch_material", err)
		return s.deferDelivery(ctx, d, "wg_dispatch_material", ErrStorage)
	}
	if !validMaterial(d, material) {
		logDelivery(d, "wg_dispatch_material", errors.New("dispatch material does not match the command"))
		return s.deferDelivery(ctx, d, "wg_dispatch_material", ErrStorage)
	}
	var psk [32]byte
	defer clear(psk[:])
	if d.Operation == "ensure" {
		psk, err = s.cfg.Box.Open(material.PSKBinding, material.PSKEnvelope)
		if err != nil {
			return s.deferDelivery(ctx, d, "wg_dispatch_decrypt", ErrStorage)
		}
	}
	current, err = s.admitted(ctx)
	if err != nil || current != admission {
		return s.deferDelivery(ctx, d, "wg_dispatch_denied", ErrDenied)
	}
	binding := journal.CounterBinding{Lifetime: material.Lifetime, NodeID: material.NodeID, UserID: material.UserID, ResourceID: material.ResourceID, Protocol: "wireguard", Generation: material.Generation}

	deadline, _ := ctx.Deadline()
	rpcCtx, cancelRPC := context.WithDeadline(ctx, deadline.Add(-dispatchSQLLimit))
	var receipt journal.Receipt
	if recoveryApply(d) {
		receipt, err = s.cfg.Client.ApplyAccountedRecovery(rpcCtx, d.Command, binding, psk)
	} else {
		receipt, err = s.cfg.Client.ApplyAccounted(rpcCtx, d.Command, binding, psk)
	}
	cancelRPC()
	clear(psk[:])
	if err != nil {
		code, class := batchFailure(err)
		logDelivery(d, code, err)
		return s.deferDelivery(ctx, d, code, class)
	}
	if ValidateReceipt(d, s.cfg.Client.AuthenticatedNode(), receipt) != nil {
		return s.deferDelivery(ctx, d, "wg_dispatch_receipt", ErrTransport)
	}
	unknown, err := s.complete(ctx, d)
	if unknown {

		return deliveryOutcome{kind: deliveryInconclusive, err: ErrStorage}
	}
	if err != nil {
		if errors.Is(err, postgres.ErrLeaseLost) {
			return deliveryOutcome{kind: deliveryDeferred}
		}
		return s.deferDelivery(ctx, d, "wg_dispatch_completion", ErrStorage)
	}
	return deliveryOutcome{kind: deliveryCompleted}
}

func validMaterial(d postgres.Delivery, m postgres.WGDispatchMaterial) bool {
	return command.ValidID(m.Lifetime) && command.ValidID(m.UserID) && m.UserID != d.ResourceID &&
		m.NodeID == d.NodeID && m.ResourceID == d.ResourceID && m.Generation == d.Generation && m.Generation > 0
}

func (s *workerState) material(ctx context.Context, d postgres.Delivery) (postgres.WGDispatchMaterial, error) {
	short, cancel := context.WithTimeout(ctx, dispatchSQLLimit)
	defer cancel()

	tx, err := s.cfg.Pool.Begin(short)
	if err != nil {
		return postgres.WGDispatchMaterial{}, err
	}
	defer func() { _ = tx.Rollback(short) }()
	material, err := s.cfg.WireGuard.DispatchMaterialTx(short, tx, d)
	if err != nil {
		return postgres.WGDispatchMaterial{}, err
	}
	if err = tx.Commit(short); err != nil {
		return postgres.WGDispatchMaterial{}, err
	}
	return material, nil
}

func (s *workerState) complete(ctx context.Context, d postgres.Delivery) (unknown bool, err error) {
	short, cancel := context.WithTimeout(ctx, dispatchSQLLimit)
	defer cancel()
	tx, err := s.cfg.Pool.Begin(short)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(short) }()
	if _, err = s.cfg.WireGuard.CompleteTx(short, tx, d); err != nil {
		return false, err
	}
	if err = tx.Commit(short); err != nil {
		return true, err
	}
	return false, nil
}

func (s *workerState) deferDelivery(ctx context.Context, d postgres.Delivery, code string, class error) deliveryOutcome {
	short, cancel := context.WithTimeout(context.WithoutCancel(ctx), dispatchSQLLimit)
	defer cancel()
	err := s.cfg.Queue.Fail(short, d.NodeID, d.ID, d.LeaseToken, code, retryAfter(d.Attempts))
	if err != nil {
		log.Printf("wireguard dispatch %s resource=%s generation=%d attempt=%d: recording %s failed, the lease will expire: %v", d.Operation, d.ResourceID, d.Generation, d.Attempts, code, err)
	}
	if err == nil && d.RecoveryProofRequired {

		return deliveryOutcome{kind: deliveryDead, err: class}
	}
	return failedDeliveryOutcome(d.Attempts, err, class)
}

func retryAfter(attempts int) time.Duration {
	delay := dispatchRetry
	for i := 1; i < attempts && delay < 5*time.Minute; i++ {
		delay *= 2
	}
	return min(delay, 5*time.Minute)
}

func failedDeliveryOutcome(attempts int, failErr, class error) deliveryOutcome {
	if errors.Is(failErr, postgres.ErrLeaseLost) {
		return deliveryOutcome{kind: deliveryDeferred}
	}
	if failErr != nil {
		return deliveryOutcome{kind: deliveryInconclusive, err: ErrStorage}
	}

	if attempts >= 10 {
		return deliveryOutcome{kind: deliveryDead, err: class}
	}
	return deliveryOutcome{kind: deliveryDeferred, err: class}
}

func dispatchError(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return fallback
}

func newBatchID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func (w *Worker) RunWork(ctx context.Context) (BatchResult, error) {
	if w == nil || w.state == nil || ctx == nil {
		return BatchResult{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return BatchResult{}, err
	}
	s := w.state
	if !s.busy.CompareAndSwap(false, true) {
		return BatchResult{}, ErrBusy
	}
	defer s.busy.Store(false)
	admission, err := s.admitted(ctx)
	if err != nil {
		return BatchResult{}, err
	}
	if err = s.requeueStuck(ctx); err != nil {
		return BatchResult{}, err
	}
	claimCtx, cancelClaim := context.WithTimeout(ctx, dispatchSQLLimit)
	deliveries, err := s.cfg.Queue.Claim(claimCtx, s.cfg.NodeID, 200, 3*time.Minute)
	cancelClaim()
	if err != nil {
		return BatchResult{}, dispatchError(ctx, err, ErrStorage)
	}
	if len(deliveries) > 0 && ctx.Err() == nil {
		_ = s.liveAdmission(ctx, admission)
	}
	var ensures, rest []postgres.Delivery
	for _, d := range deliveries {
		if batchable(d) {
			ensures = append(ensures, d)
			continue
		}
		rest = append(rest, d)
	}
	outcomes := make([]deliveryOutcome, 0, len(deliveries))
	if len(ensures) >= 2 {
		outcomes = append(outcomes, s.deliverEnsureBatch(ctx, admission, ensures)...)
	} else {
		rest = append(rest, ensures...)
	}
	if len(rest) > 0 {
		results := make(chan deliveryOutcome, len(rest))
		var joined sync.WaitGroup
		limit := s.cfg.Concurrency
		if limit < 1 {
			limit = 1
		}
		sem := make(chan struct{}, limit)
		for _, d := range rest {
			joined.Add(1)
			go func(d postgres.Delivery) {
				defer joined.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				results <- s.deliver(ctx, admission, d)
			}(d)
		}
		joined.Wait()
		close(results)
		for outcome := range results {
			outcomes = append(outcomes, outcome)
		}
	}
	result := BatchResult{Claimed: len(deliveries)}
	var denied, storage, transport bool
	for _, outcome := range outcomes {
		switch outcome.kind {
		case deliveryCompleted:
			result.Completed++
		case deliveryDeferred:
			result.Deferred++
		case deliveryDead:
			result.Dead++
		default:
			result.Inconclusive++
		}
		denied = denied || errors.Is(outcome.err, ErrDenied)
		storage = storage || errors.Is(outcome.err, ErrStorage)
		transport = transport || errors.Is(outcome.err, ErrTransport)
	}
	var failures []error
	if denied {
		failures = append(failures, ErrDenied)
	}
	if storage {
		failures = append(failures, ErrStorage)
	}
	if transport {
		failures = append(failures, ErrTransport)
	}
	if err := ctx.Err(); err != nil {
		failures = append(failures, err)
	}
	return result, errors.Join(failures...)
}

func batchFailure(err error) (string, error) {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "wg_dispatch_timeout", ErrTransport
	case errors.Is(err, wireguardexec.ErrBusy):
		return "wg_dispatch_busy", ErrTransport
	case errors.Is(err, wireguardexec.ErrDenied):
		return "wg_dispatch_denied", ErrDenied
	case errors.Is(err, wireguardexec.ErrNative):
		return "wg_dispatch_native", ErrTransport
	case errors.Is(err, wireguardexec.ErrStorage):
		return "wg_dispatch_material", ErrStorage
	case errors.Is(err, wireguardexec.ErrInvalid), errors.Is(err, localipc.ErrInvalid):
		return "wg_dispatch_invalid", ErrTransport
	case errors.Is(err, wgipc.ErrUnavailable):
		return "wg_dispatch_unavailable", ErrTransport
	default:
		return "wg_dispatch_transport", ErrTransport
	}
}

func (s *workerState) deliverEnsureBatch(parent context.Context, admission dispatchAdmission, ensures []postgres.Delivery) []deliveryOutcome {
	ctx, cancel := context.WithTimeout(parent, 150*time.Second)
	defer cancel()
	out := make([]deliveryOutcome, 0, len(ensures))
	batch, err := newBatchID()
	if err != nil {
		for _, d := range ensures {
			out = append(out, s.deferDelivery(parent, d, "wg_dispatch_transport", ErrTransport))
			clear(d.Payload)
			clear(d.Digest)
		}
		return out
	}
	staged := make([]postgres.Delivery, 0, len(ensures))
	for _, d := range ensures {
		if err := ctx.Err(); err != nil {
			code, class := batchFailure(err)
			out = append(out, s.deferDelivery(parent, d, code, class))
			continue
		}
		current, admitErr := s.admitted(ctx)
		if admitErr != nil || current != admission {
			out = append(out, s.deferDelivery(parent, d, "wg_dispatch_denied", ErrDenied))
			continue
		}
		material, materialErr := s.material(ctx, d)
		if errors.Is(materialErr, postgres.ErrLeaseLost) {
			out = append(out, deliveryOutcome{kind: deliveryDeferred})
			continue
		}
		if materialErr == nil && !validMaterial(d, material) {
			materialErr = errors.New("dispatch material does not match the command")
		}
		if materialErr != nil {
			logDelivery(d, "wg_dispatch_material", materialErr)
			out = append(out, s.deferDelivery(parent, d, "wg_dispatch_material", ErrStorage))
			continue
		}
		var psk [32]byte
		if d.Operation == "ensure" {
			psk, materialErr = s.cfg.Box.Open(material.PSKBinding, material.PSKEnvelope)
			if materialErr != nil {
				clear(psk[:])
				out = append(out, s.deferDelivery(parent, d, "wg_dispatch_decrypt", ErrStorage))
				continue
			}
		}
		cmd := d.Command
		cmd.Payload = append([]byte(nil), d.Payload...)
		binding := journal.CounterBinding{Lifetime: material.Lifetime, NodeID: material.NodeID, UserID: material.UserID, ResourceID: material.ResourceID, Protocol: "wireguard", Generation: material.Generation}
		stageErr := s.cfg.Client.StageEnsure(ctx, batch, cmd, binding, psk)
		clear(psk[:])
		clear(cmd.Payload)
		if stageErr != nil {
			code, class := batchFailure(stageErr)
			logDelivery(d, code, stageErr)
			out = append(out, s.deferDelivery(parent, d, code, class))
			continue
		}
		staged = append(staged, d)
	}
	if len(staged) < 2 {
		for _, d := range staged {
			out = append(out, s.deliver(parent, admission, d))
		}
		return out
	}
	done, failed, err := s.cfg.Client.CommitEnsures(ctx, batch)
	if err != nil {
		code, class := batchFailure(err)
		log.Printf("wireguard dispatch batch commit of %d ensures: %s: %v", len(staged), code, err)
		for _, d := range staged {
			out = append(out, s.deferDelivery(parent, d, code, class))
			clear(d.Payload)
			clear(d.Digest)
		}
		return out
	}
	if s.cfg.OnWireGuardReload != nil {
		s.cfg.OnWireGuardReload()
	}
	doneSet := map[string]bool{}
	failedSet := map[string]bool{}
	for _, id := range done {
		doneSet[id] = true
	}
	for _, id := range failed {
		failedSet[id] = true
	}
	for _, d := range staged {
		switch {
		case doneSet[d.ID]:
			receipt := journal.Receipt{CommandID: d.ID, NodeID: d.NodeID, ResourceID: d.ResourceID, Generation: d.Generation, Revision: d.Revision, Operation: d.Operation, Digest: append([]byte(nil), d.Digest...), CompletedAt: time.Now().UTC()}
			if ValidateReceipt(d, s.cfg.Client.AuthenticatedNode(), receipt) != nil {
				out = append(out, s.deferDelivery(parent, d, "wg_dispatch_receipt", ErrTransport))
				continue
			}
			unknown, completeErr := s.complete(parent, d)
			if unknown {
				out = append(out, deliveryOutcome{kind: deliveryInconclusive, err: ErrStorage})
				continue
			}
			if completeErr != nil {
				if errors.Is(completeErr, postgres.ErrLeaseLost) {
					out = append(out, deliveryOutcome{kind: deliveryDeferred})
					continue
				}
				out = append(out, s.deferDelivery(parent, d, "wg_dispatch_completion", ErrStorage))
				continue
			}
			out = append(out, deliveryOutcome{kind: deliveryCompleted})
			clear(d.Payload)
			clear(d.Digest)
		case failedSet[d.ID]:
			clear(d.Payload)
			clear(d.Digest)
			logDelivery(d, "wg_dispatch_native", errors.New("the batch apply refused this peer, it is retried on its own"))
			out = append(out, s.deferDelivery(parent, d, "wg_dispatch_native", ErrTransport))
		default:
			logDelivery(d, "wg_dispatch_native", errors.New("the batch apply returned no outcome for this peer, it is retried on its own"))
			out = append(out, s.deferDelivery(parent, d, "wg_dispatch_native", ErrTransport))
		}
	}
	return out
}

func (w *Worker) RestoreApplied(ctx context.Context) error {
	return w.restoreApplied(ctx, nil)
}

func (w *Worker) RestorePeers(ctx context.Context, keys map[[32]byte]bool) error {
	if len(keys) == 0 {
		return ErrInvalid
	}
	return w.restoreApplied(ctx, keys)
}

func restoreWanted(d postgres.Delivery, keys map[[32]byte]bool) bool {
	if keys == nil {
		return true
	}
	cmd := d.Command
	cmd.Payload = append([]byte(nil), d.Payload...)
	defer clear(cmd.Payload)
	decoded, err := wireguard.DecodePeerCommand(cmd)
	return err == nil && keys[decoded.Peer.PublicKey]
}

func (w *Worker) restoreApplied(ctx context.Context, keys map[[32]byte]bool) error {
	if w == nil || w.state == nil || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := w.state
	if !s.busy.CompareAndSwap(false, true) {
		return ErrBusy
	}
	defer s.busy.Store(false)
	admission, err := s.admitted(ctx)
	if err != nil {
		return err
	}
	failed, total, started := 0, 0, time.Now()
	var listed time.Duration
	defer func() {
		if total > 0 {
			log.Printf("wireguard restore node=%s peers=%d failed=%d took=%s list=%s", s.cfg.NodeID, total, failed, time.Since(started).Round(time.Millisecond), listed.Round(time.Millisecond))
		}
	}()
	for offset := 0; ; offset += restorePage {
		short, cancel := context.WithTimeout(ctx, dispatchSQLLimit)
		listing := time.Now()
		rows, err := s.cfg.WireGuard.AppliedEnsures(short, s.cfg.NodeID, restorePage, offset)
		listed += time.Since(listing)
		cancel()
		if err != nil {
			return dispatchError(ctx, err, ErrStorage)
		}
		listedRows := len(rows)
		if keys != nil {
			kept := rows[:0]
			for _, d := range rows {
				if restoreWanted(d, keys) {
					kept = append(kept, d)
					continue
				}
				clear(d.Payload)
				clear(d.Digest)
			}
			rows = kept
		}
		total += len(rows)
		left := rows
		if len(rows) > 0 {
			left = s.restoreBatch(ctx, admission, rows)
		}
		for attempt := 0; len(left) > 0 && attempt < 4 && pause(ctx, 2*time.Second); attempt++ {
			left = s.restoreBatch(ctx, admission, left)
		}
		failed += len(left)
		for _, d := range rows {
			clear(d.Payload)
			clear(d.Digest)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if listedRows < restorePage {
			break
		}
	}
	if total > 0 && failed == total {
		return ErrTransport
	}
	return nil
}

const restorePage = 200

func (s *workerState) restoreBatch(parent context.Context, admission dispatchAdmission, rows []postgres.Delivery) []postgres.Delivery {
	ctx, cancel := context.WithTimeout(parent, 75*time.Second)
	defer cancel()
	batch, err := newBatchID()
	if err != nil {
		return rows
	}
	if current, err := s.admitted(ctx); err != nil || current != admission {
		return rows
	}
	started := time.Now()
	materials, err := s.restoreMaterials(ctx, rows)
	read := time.Since(started)
	if err != nil {
		log.Printf("wireguard restore material for %d peers: %v", len(rows), err)
		return rows
	}
	staged := make([]postgres.Delivery, 0, len(rows))
	var failed []postgres.Delivery
	for i, d := range rows {
		if err := s.stageRestore(ctx, batch, d, materials[i]); err != nil {
			failed = append(failed, d)
			logDelivery(d, "wg_restore_stage", err)
			continue
		}
		staged = append(staged, d)
	}
	if len(staged) == 0 {
		return failed
	}
	staging := time.Since(started) - read
	done, _, err := s.cfg.Client.CommitRestores(ctx, batch)
	log.Printf("wireguard restore panel batch peers=%d material=%s stage=%s commit=%s", len(staged), read.Round(time.Millisecond), staging.Round(time.Millisecond), (time.Since(started) - read - staging).Round(time.Millisecond))
	if err != nil {
		log.Printf("wireguard restore batch of %d peers: %v", len(staged), err)
		return append(failed, staged...)
	}
	ok := make(map[string]bool, len(done))
	for _, id := range done {
		ok[id] = true
	}
	for _, d := range staged {
		if !ok[d.ID] {
			failed = append(failed, d)
			logDelivery(d, "wg_restore", ErrTransport)
		}
	}
	return failed
}

func (s *workerState) restoreMaterials(ctx context.Context, rows []postgres.Delivery) ([]*postgres.WGDispatchMaterial, error) {
	out := make([]*postgres.WGDispatchMaterial, len(rows))
	errs := make([]error, restoreReaders)
	var group sync.WaitGroup
	for w := 0; w < restoreReaders; w++ {
		group.Add(1)
		go func(w int) {
			defer group.Done()
			errs[w] = s.readMaterials(ctx, rows, out, w)
		}(w)
	}
	group.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

const restoreReaders = 4

func (s *workerState) readMaterials(ctx context.Context, rows []postgres.Delivery, out []*postgres.WGDispatchMaterial, w int) error {
	short, cancel := context.WithTimeout(ctx, 4*dispatchSQLLimit)
	defer cancel()
	tx, err := s.cfg.Pool.Begin(short)
	if err != nil {
		return ErrStorage
	}
	defer func() { _ = tx.Rollback(short) }()
	for i := w; i < len(rows); i += restoreReaders {
		d := rows[i]
		point, err := tx.Begin(short)
		if err != nil {
			return ErrStorage
		}
		material, err := s.cfg.WireGuard.AppliedMaterialTx(short, point, d)
		if err != nil {
			_ = point.Rollback(short)
			continue
		}
		if err = point.Commit(short); err != nil {
			return ErrStorage
		}
		if validMaterial(d, material) {
			m := material
			out[i] = &m
		}
	}
	if err = tx.Commit(short); err != nil {
		return ErrStorage
	}
	return nil
}

func (s *workerState) stageRestore(ctx context.Context, batch string, d postgres.Delivery, material *postgres.WGDispatchMaterial) error {
	if material == nil {
		return ErrStorage
	}
	psk, err := s.cfg.Box.Open(material.PSKBinding, material.PSKEnvelope)
	defer clear(psk[:])
	if err != nil {
		return ErrStorage
	}
	cmd := d.Command
	cmd.Payload = append([]byte(nil), d.Payload...)
	defer clear(cmd.Payload)
	binding := journal.CounterBinding{Lifetime: material.Lifetime, NodeID: material.NodeID, UserID: material.UserID, ResourceID: material.ResourceID, Protocol: "wireguard", Generation: material.Generation}
	return s.cfg.Client.StageEnsure(ctx, batch, cmd, binding, psk)
}

func logDelivery(d postgres.Delivery, code string, err error) {
	log.Printf("wireguard dispatch %s resource=%s generation=%d revision=%d attempt=%d: %s: %v", d.Operation, d.ResourceID, d.Generation, d.Revision, d.Attempts, code, err)
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
