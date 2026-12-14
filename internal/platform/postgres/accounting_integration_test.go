package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"github.com/jackc/pgx/v5/pgxpool"
)

const accountingUser = "33333333-3333-4333-8333-333333333333"
const accountingOtherUser = "44444444-4444-4444-8444-444444444444"

func counterBinding(lifetime string) CounterBinding {
	return CounterBinding{Lifetime: lifetime, NodeID: testNode, UserID: accountingUser, Protocol: "wireguard"}
}

func accountingBaseline(lifetime string) accounting.Sample {
	return accounting.Sample{Lifetime: lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}
}

func registerCounter(t *testing.T, store *AccountingStore, ctx context.Context, binding CounterBinding, baseline accounting.Sample) {
	t.Helper()
	created, err := store.RegisterLifetime(ctx, binding, baseline)
	if err != nil || !created {
		t.Fatalf("registration created=%v error=%v", created, err)
	}
}

func accountingTotals(t *testing.T, pool *pgxpool.Pool, ctx context.Context, userID, protocol string) accounting.Credit {
	t.Helper()
	var total accounting.Credit
	query := `SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1`
	args := []any{userID}
	if protocol != "" {
		query = `SELECT upload_bytes,download_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol=$2`
		args = append(args, protocol)
	}
	if err := pool.QueryRow(ctx, query, args...).Scan(&total.UploadBytes, &total.DownloadBytes); err != nil {
		t.Fatal(err)
	}
	return total
}

func accountingCheckpoint(t *testing.T, pool *pgxpool.Pool, ctx context.Context, lifetime string) accounting.Sample {
	t.Helper()
	var sample accounting.Sample
	if err := pool.QueryRow(ctx, `SELECT lifetime,sequence,upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1`, lifetime).Scan(&sample.Lifetime, &sample.Sequence, &sample.UploadBytes, &sample.DownloadBytes, &sample.Terminal); err != nil {
		t.Fatal(err)
	}
	return sample
}

func TestAccountingBaselineRegistrationIsImmutableAndUncredited(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	binding, base := counterBinding("registered"), accountingBaseline("registered")
	registerCounter(t, store, ctx, binding, base)
	if got := accountingTotals(t, pool, ctx, binding.UserID, ""); got != (accounting.Credit{}) {
		t.Fatalf("existing daemon baseline credited: %+v", got)
	}
	next := base
	next.Sequence++
	next.UploadBytes += 17
	if receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{next}); err != nil || len(receipts) != 1 {
		t.Fatalf("ingest receipts=%d error=%v", len(receipts), err)
	}
	if created, err := store.RegisterLifetime(ctx, binding, base); err != nil || created {
		t.Fatalf("original registration retry created=%v error=%v", created, err)
	}
	if got := accountingCheckpoint(t, pool, ctx, base.Lifetime); got != next {
		t.Fatal("registration retry rewound checkpoint")
	}
	for _, mutation := range []string{"node", "user", "protocol", "baseline"} {
		t.Run(mutation, func(t *testing.T) {
			changedBinding, changedBase := binding, base
			switch mutation {
			case "node":
				changedBinding.NodeID = otherNode
			case "user":
				changedBinding.UserID = accountingOtherUser
			case "protocol":
				changedBinding.Protocol = "openvpn"
			case "baseline":
				changedBase.DownloadBytes++
			}
			if created, err := store.RegisterLifetime(ctx, changedBinding, changedBase); created || !errors.Is(err, ErrCounterBindingConflict) {
				t.Fatalf("changed registration created=%v error=%v", created, err)
			}
		})
	}
}

func TestAccountingBatchReceiptsAndTerminalConserveExactCredit(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	binding, base := counterBinding("exact"), accountingBaseline("exact")
	registerCounter(t, store, ctx, binding, base)
	second := accounting.Sample{Lifetime: base.Lifetime, Sequence: 2, UploadBytes: 100_000_100, DownloadBytes: 200_000_200}
	terminal := accounting.Sample{Lifetime: base.Lifetime, Sequence: 4, UploadBytes: 100_000_119, DownloadBytes: 200_000_230, Terminal: true}
	stream := []accounting.Sample{second, second, base, terminal, terminal, second}
	receipts, err := store.IngestBatch(ctx, testNode, stream)
	if err != nil || len(receipts) != len(stream) {
		t.Fatalf("receipts=%d error=%v", len(receipts), err)
	}
	previous := base
	for i, sample := range stream {
		expected, err := accounting.Advance(&previous, sample)
		if err != nil {
			t.Fatal(err)
		}
		got := receipts[i]
		if got.Sample != sample || got.Checkpoint != expected.Checkpoint || got.Credit != expected.Credit || got.Duplicate != expected.Duplicate || got.Stale != expected.Stale {
			t.Fatalf("receipt %d mismatch: %+v", i, got)
		}
		previous = expected.Checkpoint
	}
	want := accounting.Credit{UploadBytes: 100_000_019, DownloadBytes: 200_000_030}
	for _, protocol := range []string{"", binding.Protocol} {
		if total := accountingTotals(t, pool, ctx, binding.UserID, protocol); total != want {
			t.Fatalf("credit clipped/duplicated: %+v want %+v", total, want)
		}
	}
	reopen := terminal
	reopen.Sequence++
	reopen.Terminal = false
	if receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{reopen}); receipts != nil || !errors.Is(err, accounting.ErrClosed) {
		t.Fatalf("terminal reopened receipts=%v error=%v", receipts, err)
	}
}

func TestAccountingBatchFailureRollsBackAllLifetimes(t *testing.T) {
	for _, failure := range []string{"conflict", "regression", "ownership", "database", "commit"} {
		t.Run(failure, func(t *testing.T) {
			pool, ctx := database(t)
			store := NewAccountingStore(pool)
			first, second := accountingBaseline("first"), accountingBaseline("second")
			registerCounter(t, store, ctx, counterBinding(first.Lifetime), first)
			binding := counterBinding(second.Lifetime)
			if failure == "ownership" {
				binding.NodeID = otherNode
			}
			registerCounter(t, store, ctx, binding, second)
			valid := first
			valid.Sequence++
			valid.UploadBytes += 10
			bad := second
			var expected error
			switch failure {
			case "conflict":
				bad.DownloadBytes++
				expected = accounting.ErrConflict
			case "regression":
				bad.Sequence++
				bad.DownloadBytes--
				expected = accounting.ErrRegression
			case "ownership":
				expected = ErrCounterOwnership
			case "database":
				if _, err := pool.Exec(ctx, `ALTER TABLE accounting_protocol_totals ADD CONSTRAINT injected_failure CHECK (upload_bytes < 5)`); err != nil {
					t.Fatal(err)
				}
			case "commit":
				if _, err := pool.Exec(ctx, `CREATE FUNCTION reject_accounting_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected commit rejection' USING ERRCODE='23514'; END $$;
 CREATE CONSTRAINT TRIGGER reject_accounting_commit AFTER UPDATE ON accounting_protocol_totals DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_accounting_commit()`); err != nil {
					t.Fatal(err)
				}
			}
			receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{valid, bad})
			if receipts != nil || err == nil || expected != nil && !errors.Is(err, expected) {
				t.Fatalf("failed batch receipts=%v error=%v want=%v", receipts, err, expected)
			}
			for _, original := range []accounting.Sample{first, second} {
				if got := accountingCheckpoint(t, pool, ctx, original.Lifetime); got != original {
					t.Fatal("failed batch committed a checkpoint")
				}
			}
			for _, protocol := range []string{"", binding.Protocol} {
				if got := accountingTotals(t, pool, ctx, binding.UserID, protocol); got != (accounting.Credit{}) {
					t.Fatalf("failed batch committed credit: %+v", got)
				}
			}
		})
	}
}

func TestAccountingUnregisteredLifetimeDoesNotBlockRegisteredSample(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	first := accountingBaseline("kept")
	registerCounter(t, store, ctx, counterBinding(first.Lifetime), first)
	valid := first
	valid.Sequence++
	valid.UploadBytes += 10
	missing := accountingBaseline("unregistered")
	missing.Sequence++
	missing.UploadBytes += 50
	receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{valid, missing})
	if err != nil || errors.Is(err, ErrCounterNotRegistered) || len(receipts) != 2 {
		t.Fatalf("receipts=%v error=%v", receipts, err)
	}
	if receipts[0].Sample != valid || receipts[0].Stale || receipts[0].Credit.UploadBytes != 10 {
		t.Fatalf("registered receipt %+v", receipts[0])
	}
	if receipts[1].Sample != missing || !receipts[1].Stale || receipts[1].Credit != (accounting.Credit{}) {
		t.Fatalf("missing receipt %+v", receipts[1])
	}
	if got := accountingCheckpoint(t, pool, ctx, first.Lifetime); got != valid {
		t.Fatalf("registered checkpoint %+v", got)
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM accounting_lifetimes WHERE lifetime=$1`, missing.Lifetime).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unregistered lifetime was created count=%d error=%v", count, err)
	}
	if got := accountingTotals(t, pool, ctx, accountingUser, ""); got != (accounting.Credit{UploadBytes: 10}) {
		t.Fatalf("credit %+v", got)
	}
}

func TestAccountingValidationPrecedesDatabase(t *testing.T) {
	store, ctx := NewAccountingStore(nil), context.Background()
	base := accountingBaseline("valid")
	for _, sample := range []accounting.Sample{{}, {Lifetime: "bad", Sequence: 0}, {Lifetime: "bad", Sequence: 1, UploadBytes: -1}, {Lifetime: "nul\x00", Sequence: 1}, {Lifetime: string([]byte{0xff}), Sequence: 1}} {
		if receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{base, sample}); receipts != nil || !errors.Is(err, accounting.ErrInvalid) {
			t.Fatalf("invalid sample receipts=%v error=%v", receipts, err)
		}
	}
	for _, samples := range [][]accounting.Sample{nil, make([]accounting.Sample, 257)} {
		if _, err := store.IngestBatch(ctx, testNode, samples); !errors.Is(err, accounting.ErrInvalid) {
			t.Fatal(err)
		}
	}
	if _, err := store.IngestBatch(ctx, "invalid-node", []accounting.Sample{base}); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal(err)
	}
	for _, mutation := range []string{"node", "user", "protocol", "lifetime", "baseline"} {
		binding, sample := counterBinding("valid"), base
		switch mutation {
		case "node":
			binding.NodeID = ""
		case "user":
			binding.UserID = "00000000-0000-0000-0000-000000000000"
		case "protocol":
			binding.Protocol = "cisco"
		case "lifetime":
			binding.Lifetime = "different"
		case "baseline":
			sample.Sequence = 0
		}
		if _, err := store.RegisterLifetime(ctx, binding, sample); !errors.Is(err, accounting.ErrInvalid) {
			t.Fatalf("invalid %s: %v", mutation, err)
		}
	}
}

func TestAccountingConcurrentDuplicateCreditsOnce(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	base := accountingBaseline("concurrent")
	registerCounter(t, store, ctx, counterBinding(base.Lifetime), base)
	next := base
	next.Sequence++
	next.UploadBytes += 123
	next.DownloadBytes += 456
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	credits := make(chan accounting.Credit, 16)
	for range 16 {
		wg.Go(func() {
			r, err := store.IngestBatch(ctx, testNode, []accounting.Sample{next})
			errs <- err
			if err == nil {
				credits <- r[0].Credit
			}
		})
	}
	wg.Wait()
	close(errs)
	close(credits)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var sum accounting.Credit
	for credit := range credits {
		sum.UploadBytes += credit.UploadBytes
		sum.DownloadBytes += credit.DownloadBytes
	}
	want := accounting.Credit{UploadBytes: 123, DownloadBytes: 456}
	if sum != want || accountingTotals(t, pool, ctx, accountingUser, "") != want {
		t.Fatalf("concurrent duplicate credit=%+v", sum)
	}
}

func TestAccountingConcurrentSharedUsersAcrossNodes(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	const workers = 12
	var batches [workers][]accounting.Sample
	for i := range workers {
		for j, user := range []string{accountingUser, accountingOtherUser} {
			life := fmt.Sprintf("worker-%02d-user-%d", i, j)
			binding := counterBinding(life)
			binding.UserID = user
			if i%2 != 0 {
				binding.NodeID = otherNode
				binding.Protocol = "ocserv"
			}
			base := accounting.Sample{Lifetime: life, Sequence: 1}
			registerCounter(t, store, ctx, binding, base)
			batches[i] = append(batches[i], accounting.Sample{Lifetime: life, Sequence: 2, UploadBytes: 7, DownloadBytes: 11})
		}
		if i%2 != 0 {
			batches[i][0], batches[i][1] = batches[i][1], batches[i][0]
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Go(func() {
			node := testNode
			if i%2 != 0 {
				node = otherNode
			}
			_, err := store.IngestBatch(ctx, node, batches[i])
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{accountingUser, accountingOtherUser} {
		if got := accountingTotals(t, pool, ctx, user, ""); got != (accounting.Credit{UploadBytes: workers * 7, DownloadBytes: workers * 11}) {
			t.Fatalf("lost aggregate update: %+v", got)
		}
		for _, protocol := range []string{"wireguard", "ocserv"} {
			if got := accountingTotals(t, pool, ctx, user, protocol); got != (accounting.Credit{UploadBytes: workers / 2 * 7, DownloadBytes: workers / 2 * 11}) {
				t.Fatalf("protocol aggregate: %+v", got)
			}
		}
	}
}

func TestAccountingOverflowRollsBackCheckpointAndTotals(t *testing.T) {
	for _, scope := range []string{"user", "protocol", "batch"} {
		t.Run(scope, func(t *testing.T) {
			pool, ctx := database(t)
			store := NewAccountingStore(pool)
			base := accounting.Sample{Lifetime: "overflow", Sequence: 1}
			registerCounter(t, store, ctx, counterBinding(base.Lifetime), base)
			next := accounting.Sample{Lifetime: base.Lifetime, Sequence: 2, UploadBytes: 1}
			batch := []accounting.Sample{next}
			if scope == "batch" {
				other := accounting.Sample{Lifetime: "overflow-other", Sequence: 1}
				registerCounter(t, store, ctx, counterBinding(other.Lifetime), other)
				batch = append(batch, accounting.Sample{Lifetime: other.Lifetime, Sequence: 2, UploadBytes: math.MaxInt64})
			} else {
				table := "accounting_user_totals"
				if scope == "protocol" {
					table = "accounting_protocol_totals"
				}
				if _, err := pool.Exec(ctx, `UPDATE `+table+` SET upload_bytes=$1`, int64(math.MaxInt64)); err != nil {
					t.Fatal(err)
				}
			}
			before := accountingTotals(t, pool, ctx, accountingUser, "")
			beforeProtocol := accountingTotals(t, pool, ctx, accountingUser, "wireguard")
			if receipts, err := store.IngestBatch(ctx, testNode, batch); receipts != nil || !errors.Is(err, ErrAccountingOverflow) {
				t.Fatalf("overflow receipts=%v error=%v", receipts, err)
			}
			if accountingCheckpoint(t, pool, ctx, base.Lifetime) != base || accountingTotals(t, pool, ctx, accountingUser, "") != before || accountingTotals(t, pool, ctx, accountingUser, "wireguard") != beforeProtocol {
				t.Fatal("overflow transaction partially committed")
			}
		})
	}
}

func TestAccountingConcurrentRegisterHasOneWinner(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	base := accountingBaseline("registration-race")
	var wg sync.WaitGroup
	winners := make(chan bool, 8)
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			created, err := store.RegisterLifetime(ctx, counterBinding(base.Lifetime), base)
			winners <- created
			errs <- err
		})
	}
	wg.Wait()
	close(winners)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	count := 0
	for created := range winners {
		if created {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("registration winners=%d", count)
	}
}

func TestAccountingFullBatchAndZeroCreditCheckpoints(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	base := accountingBaseline("full-batch")
	registerCounter(t, store, ctx, counterBinding(base.Lifetime), base)
	batch := make([]accounting.Sample, 256)
	for i := range batch {
		batch[i] = base
		batch[i].Sequence += int64(i + 1)
	}
	batch[len(batch)-1].Terminal = true
	receipts, err := store.IngestBatch(ctx, testNode, batch)
	if err != nil || len(receipts) != len(batch) {
		t.Fatalf("full batch receipt count=%d error=%v", len(receipts), err)
	}
	for _, receipt := range receipts {
		if receipt.Credit != (accounting.Credit{}) || receipt.Duplicate || receipt.Stale {
			t.Fatalf("zero-byte progress misclassified: %+v", receipt)
		}
	}
	if accountingCheckpoint(t, pool, ctx, base.Lifetime) != batch[len(batch)-1] || accountingTotals(t, pool, ctx, accountingUser, "") != (accounting.Credit{}) {
		t.Fatal("zero-byte terminal progress was not persisted exactly")
	}
	retry, err := store.IngestBatch(ctx, testNode, []accounting.Sample{batch[len(batch)-1]})
	if err != nil || len(retry) != 1 || !retry[0].Duplicate || retry[0].Credit != (accounting.Credit{}) {
		t.Fatalf("terminal retry=%+v error=%v", retry, err)
	}
}

func TestAccountingTerminalBaselineAndProtocolTotals(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	for _, protocol := range []string{"openvpn", "wireguard", "ocserv", "l2tp"} {
		binding, base := counterBinding(protocol), accountingBaseline(protocol)
		binding.Protocol = protocol
		base.Terminal = true
		registerCounter(t, store, ctx, binding, base)
		receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{base})
		if err != nil || len(receipts) != 1 || !receipts[0].Duplicate || receipts[0].Credit != (accounting.Credit{}) {
			t.Fatalf("terminal baseline %s receipt=%+v error=%v", protocol, receipts, err)
		}
		if got := accountingTotals(t, pool, ctx, accountingUser, protocol); got != (accounting.Credit{}) {
			t.Fatalf("existing terminal daemon credited: %+v", got)
		}
		base.Sequence++
		if receipts, err := store.IngestBatch(ctx, testNode, []accounting.Sample{base}); receipts != nil || !errors.Is(err, accounting.ErrClosed) {
			t.Fatalf("terminal baseline reopened: receipts=%+v error=%v", receipts, err)
		}
	}
}

func TestAccountingOverlappingLifetimeBatchesUseStableLockOrder(t *testing.T) {
	pool, ctx := database(t)
	store := NewAccountingStore(pool)
	for _, life := range []string{"overlap-a", "overlap-b"} {
		registerCounter(t, store, ctx, counterBinding(life), accounting.Sample{Lifetime: life, Sequence: 1})
	}
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Go(func() {
			value := int64(i + 1)
			first := accounting.Sample{Lifetime: "overlap-a", Sequence: value + 1, UploadBytes: value * 7, DownloadBytes: value * 11}
			second := first
			second.Lifetime = "overlap-b"
			if i%2 != 0 {
				first, second = second, first
			}
			_, err := store.IngestBatch(ctx, testNode, []accounting.Sample{first, second})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := accounting.Credit{UploadBytes: 2 * workers * 7, DownloadBytes: 2 * workers * 11}
	if got := accountingTotals(t, pool, ctx, accountingUser, ""); got != want {
		t.Fatalf("overlapping batches lost or duplicated credit: %+v", got)
	}
}
