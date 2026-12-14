package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const testNode = "11111111-1111-4111-8111-111111111111"
const otherNode = "22222222-2222-4222-8222-222222222222"

func command(n int) Command {
	return Command{ID: fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", n), NodeID: testNode, ResourceID: fmt.Sprintf("bbbbbbbb-bbbb-4bbb-8bbb-%012d", n), Generation: 1, Revision: 1, Operation: "ensure", Payload: []byte(`{"public_key":"fixture-public-only","allowed_ip":"192.0.2.1/32"}`)}
}

func database(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	pool, ctx := databaseEmpty(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool, ctx
}

func databaseEmpty(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	path := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if path == "" {
		t.Skip("NOT_RUN: explicit private test database DSN file required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read private test DSN")
	}
	config, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal("invalid private test DSN")
	}
	if !strings.HasPrefix(config.ConnConfig.Database, "apadana_go_test") {
		t.Fatal("refusing non-test database")
	}
	config.MaxConns = 8
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	admin, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal("test database unavailable")
	}
	t.Cleanup(admin.Close)
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	schema := "test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	config = config.Copy()
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("test schema cleanup failed")
		}
	})
	return pool, ctx
}

func mustPublish(t *testing.T, q *Queue, ctx context.Context, c Command) {
	t.Helper()
	created, err := q.Publish(ctx, c)
	if err != nil || !created {
		t.Fatalf("publish created=%v err=%v", created, err)
	}
}
func mustClaim(t *testing.T, q *Queue, ctx context.Context, limit int) []Delivery {
	t.Helper()
	items, err := q.Claim(ctx, testNode, limit, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func TestMigrationIsRepeatableAndDetectsDrift(t *testing.T) {
	pool, ctx := database(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE schema_migrations SET sha256='tampered'"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err == nil {
		t.Fatal("changed migration checksum accepted")
	}
}

func TestPublishAndAcknowledgeIdempotency(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	c := command(1)
	mustPublish(t, q, ctx, c)
	if inserted, err := q.Publish(ctx, c); inserted || err != nil {
		t.Fatalf("duplicate: %v %v", inserted, err)
	}
	items := mustClaim(t, q, ctx, 10)
	if len(items) != 1 {
		t.Fatalf("deliveries=%d", len(items))
	}
	d := items[0]
	for i := 0; i < 2; i++ {
		if err := q.Acknowledge(ctx, testNode, d.ID, d.LeaseToken, d.Digest); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.Acknowledge(ctx, otherNode, d.ID, d.LeaseToken, d.Digest); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("wrong node ACK=%v", err)
	}
	if items := mustClaim(t, q, ctx, 10); len(items) != 0 {
		t.Fatal("applied command redelivered")
	}
}

func TestSupersededLeaseCannotAcknowledgeOrRenew(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	first := command(1)
	mustPublish(t, q, ctx, first)
	d := mustClaim(t, q, ctx, 1)[0]
	next := first
	next.ID = command(2).ID
	next.Revision = 2
	next.Operation = "remove"
	next.Payload = []byte(`{}`)
	mustPublish(t, q, ctx, next)
	if err := q.Acknowledge(ctx, testNode, d.ID, d.LeaseToken, d.Digest); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale ACK=%v", err)
	}
	if err := q.Renew(ctx, testNode, d.ID, d.LeaseToken, time.Minute); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale renew=%v", err)
	}
	if inserted, err := q.Publish(ctx, first); inserted || err != nil {
		t.Fatal("accepted old retry must be a no-op")
	}
	old := first
	old.ID = command(3).ID
	if _, err := q.Publish(ctx, old); !errors.Is(err, ErrStale) {
		t.Fatalf("unseen old version=%v", err)
	}
	remaining := mustClaim(t, q, ctx, 10)
	if len(remaining) != 1 || remaining[0].ID != next.ID {
		t.Fatal("latest intent not sole deliverable")
	}
}

func TestRequeueStuckRejectsBadInput(t *testing.T) {
	if n, err := (*Queue)(nil).RequeueStuck(context.Background(), testNode, 0); n != 0 || !errors.Is(err, ErrInvalid) {
		t.Fatal("nil queue accepted", err)
	}
	q := NewQueue(nil)
	if n, err := q.RequeueStuck(context.Background(), "", 0); n != 0 || !errors.Is(err, ErrInvalid) {
		t.Fatal("empty node accepted", err)
	}
	if n, err := q.RequeueStuck(context.Background(), testNode, -time.Millisecond); n != 0 || !errors.Is(err, ErrInvalid) {
		t.Fatal("negative wait accepted", err)
	}
	if n, err := q.RequeueStuck(context.Background(), testNode, time.Hour+time.Millisecond); n != 0 || !errors.Is(err, ErrInvalid) {
		t.Fatal("unbounded wait accepted", err)
	}
}

func TestConflictingCommandRollsBackDesiredState(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	first := command(1)
	mustPublish(t, q, ctx, first)
	conflict := command(2)
	conflict.ID = first.ID
	if _, err := q.Publish(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("reused command id=%v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM sync_resources").Scan(&count); err != nil || count != 1 {
		t.Fatalf("resource orphan count=%d err=%v", count, err)
	}
	conflict = first
	conflict.ID = command(3).ID
	conflict.Payload = []byte(`{"changed":true}`)
	if _, err := q.Publish(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("same version payload conflict=%v", err)
	}
}

func TestDatabaseFailureRollsBackDesiredAndSupersession(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	first := command(1)
	mustPublish(t, q, ctx, first)
	if _, err := pool.Exec(ctx, `ALTER TABLE sync_commands ADD CONSTRAINT injected_failure CHECK (revision < 2)`); err != nil {
		t.Fatal(err)
	}
	next := first
	next.ID = command(2).ID
	next.Revision = 2
	if _, err := q.Publish(ctx, next); err == nil {
		t.Fatal("injected insert failure not observed")
	}
	var current string
	if err := pool.QueryRow(ctx, "SELECT command_id::text FROM sync_resources").Scan(&current); err != nil || current != first.ID {
		t.Fatal("desired state survived failed outbox write")
	}
	d := mustClaim(t, q, ctx, 10)
	if len(d) != 1 || d[0].ID != first.ID {
		t.Fatal("old work incorrectly superseded after rollback")
	}
}

func TestExpiredLeaseGetsNewToken(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	mustPublish(t, q, ctx, command(1))
	old := mustClaim(t, q, ctx, 1)[0]
	if _, err := pool.Exec(ctx, `UPDATE sync_commands SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1`, old.ID); err != nil {
		t.Fatal(err)
	}
	if err := q.Acknowledge(ctx, testNode, old.ID, old.LeaseToken, old.Digest); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expired ACK=%v", err)
	}
	current := mustClaim(t, q, ctx, 1)[0]
	if current.LeaseToken == old.LeaseToken || current.Attempts != 2 {
		t.Fatal("lease not fenced")
	}
	if err := q.Acknowledge(ctx, testNode, old.ID, old.LeaseToken, old.Digest); !errors.Is(err, ErrLeaseLost) {
		t.Fatal("old worker credited new lease")
	}
	if err := q.Renew(ctx, testNode, current.ID, current.LeaseToken, time.Minute); err != nil {
		t.Fatal(err)
	}
	wrong := append([]byte(nil), current.Digest...)
	wrong[0] ^= 1
	if err := q.Acknowledge(ctx, testNode, current.ID, current.LeaseToken, wrong); !errors.Is(err, ErrLeaseLost) {
		t.Fatal("wrong receipt digest accepted")
	}
	if err := q.Acknowledge(ctx, testNode, current.ID, current.LeaseToken, current.Digest); err != nil {
		t.Fatal(err)
	}
}

func TestParallelClaimsAreDisjointAndBounded(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	for i := 1; i <= 40; i++ {
		mustPublish(t, q, ctx, command(i))
	}
	var wg sync.WaitGroup
	results := make(chan []Delivery, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Go(func() { items, err := q.Claim(ctx, testNode, 5, time.Minute); results <- items; errs <- err })
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for items := range results {
		if len(items) > 5 {
			t.Fatal("unbounded batch")
		}
		for _, d := range items {
			if seen[d.ID] {
				t.Fatal("double claim")
			}
			seen[d.ID] = true
		}
	}
	if len(seen) != 40 {
		t.Fatalf("claimed=%d", len(seen))
	}
}

func TestConcurrentInitialPublishHasOneWinner(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	c := command(1)
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Go(func() { created, err := q.Publish(ctx, c); results <- created; errs <- err })
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	winners := 0
	for v := range results {
		if v {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("winners=%d", winners)
	}
}

func TestUrgentRemovalAheadOfBulk(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	for i := 1; i <= 20; i++ {
		mustPublish(t, q, ctx, command(i))
	}
	urgent := command(21)
	urgent.Operation = "remove"
	mustPublish(t, q, ctx, urgent)
	d := mustClaim(t, q, ctx, 1)
	if len(d) != 1 || d[0].ID != urgent.ID {
		t.Fatal("urgent removal stuck behind bulk")
	}
	if other, err := q.Claim(ctx, otherNode, 10, time.Minute); err != nil || len(other) != 0 {
		t.Fatal("cross-node delivery")
	}
}

func TestFailedDeliveryBackoffAndDeadLetter(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	mustPublish(t, q, ctx, command(1))
	d := mustClaim(t, q, ctx, 1)[0]
	if err := q.Fail(ctx, testNode, d.ID, d.LeaseToken, "native_timeout", time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(mustClaim(t, q, ctx, 1)) != 0 {
		t.Fatal("retry ignored backoff")
	}
	if _, err := pool.Exec(ctx, `UPDATE sync_commands SET available_at=clock_timestamp()-interval '1 second',attempts=9`); err != nil {
		t.Fatal(err)
	}
	d = mustClaim(t, q, ctx, 1)[0]
	if err := q.Fail(ctx, testNode, d.ID, d.LeaseToken, "native_timeout", time.Minute); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := pool.QueryRow(ctx, "SELECT state FROM sync_commands").Scan(&state); err != nil || state != "dead" {
		t.Fatalf("deadletter=%s err=%v", state, err)
	}
}

func TestQueueValidationBeforeDatabase(t *testing.T) {
	q := NewQueue(nil)
	ctx := context.Background()
	c := command(1)
	c.Payload = []byte(`[]`)
	if _, err := q.Publish(ctx, c); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	for _, limit := range []int{0, 201} {
		if _, err := q.Claim(ctx, testNode, limit, time.Minute); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	if _, err := q.Claim(ctx, testNode, 1, 0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := q.Fail(ctx, testNode, command(1).ID, command(2).ID, "raw secret stderr!", time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestCanonicalPayloadSurvivesStorage(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	c := command(1)
	c.Payload = []byte(`{"exponent":1e2,"negative_zero":-0,"fraction":1.2000}`)
	mustPublish(t, q, ctx, c)
	d := mustClaim(t, q, ctx, 1)[0]
	_, sum, err := normalize(d.Command)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sum, d.Digest) {
		t.Fatal("database rewrote hashed wire payload")
	}
}

func TestRepeatedWorkerCrashHasBoundedRetries(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	mustPublish(t, q, ctx, command(1))
	for i := 1; i <= 10; i++ {
		d := mustClaim(t, q, ctx, 1)
		if len(d) != 1 || d[0].Attempts != i {
			t.Fatalf("attempt %d not delivered once", i)
		}
		if _, err := pool.Exec(ctx, `UPDATE sync_commands SET lease_until=clock_timestamp()-interval '1 second'`); err != nil {
			t.Fatal(err)
		}
	}
	if len(mustClaim(t, q, ctx, 1)) != 0 {
		t.Fatal("poison command retried past budget")
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM sync_commands`).Scan(&state); err != nil || state != "dead" {
		t.Fatal("crashed poison command not dead-lettered")
	}
}

func TestBatchDeliveryPreservesUrgentOrdering(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	for i := 1; i <= 10; i++ {
		c := command(i)
		if i >= 8 {
			c.Operation = "remove"
		}
		mustPublish(t, q, ctx, c)
	}
	d := mustClaim(t, q, ctx, 10)
	if len(d) != 10 {
		t.Fatal("incomplete batch")
	}
	for i := 0; i < 3; i++ {
		if d[i].Operation != "remove" {
			t.Fatal("urgent item behind bulk in returned batch")
		}
	}
}

func TestDomainTransactionRollbackCannotPublish(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	if _, err := pool.Exec(ctx, `CREATE TABLE test_domain (id integer PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	intentional := errors.New("domain aborted")
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO test_domain VALUES (1)`); err != nil {
			return err
		}
		if _, err := PublishTx(ctx, tx, command(1)); err != nil {
			return err
		}
		return intentional
	})
	if !errors.Is(err, intentional) {
		t.Fatal(err)
	}
	if len(mustClaim(t, q, ctx, 10)) != 0 {
		t.Fatal("domain rollback leaked a deliverable command")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sync_resources`).Scan(&count); err != nil || count != 0 {
		t.Fatal("domain rollback leaked desired state")
	}
}

func TestLockedExhaustedCommandDoesNotBlockReadyWork(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	poison := command(1)
	mustPublish(t, q, ctx, poison)
	mustClaim(t, q, ctx, 1)
	if _, err := pool.Exec(ctx, `UPDATE sync_commands SET attempts=10,lease_until=clock_timestamp()-interval '1 second' WHERE id=$1`, poison.ID); err != nil {
		t.Fatal(err)
	}
	urgent := command(2)
	urgent.Operation = "remove"
	mustPublish(t, q, ctx, urgent)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT id FROM sync_commands WHERE id=$1 FOR UPDATE`, poison.ID); err != nil {
		t.Fatal(err)
	}
	claimContext, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	items, err := q.Claim(claimContext, testNode, 1, time.Minute)
	if err != nil || len(items) != 1 || items[0].ID != urgent.ID {
		t.Fatalf("locked exhausted work blocked independent urgent delivery: %v", err)
	}
}

type queryBarrierKey struct{}
type acceptedIDBarrier struct {
	reached, resume chan struct{}
	once            sync.Once
}

func (b *acceptedIDBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, queryBarrierKey{}, data.SQL == `SELECT digest FROM sync_commands WHERE id=$1`)
}
func (b *acceptedIDBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if blocked, _ := ctx.Value(queryBarrierKey{}).(bool); !blocked {
		return
	}
	b.once.Do(func() {
		close(b.reached)
		select {
		case <-b.resume:
		case <-ctx.Done():
		}
	})
}

func TestAcceptedRetryAfterConcurrentSupersessionIsNoOp(t *testing.T) {
	pool, ctx := database(t)
	q := NewQueue(pool)
	barrier := &acceptedIDBarrier{reached: make(chan struct{}), resume: make(chan struct{})}
	config := pool.Config().ConnConfig.Copy()
	config.Tracer = barrier
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var release sync.Once
	resume := func() { release.Do(func() { close(barrier.resume) }) }
	defer resume()
	c := command(1)
	result := make(chan error, 1)
	go func() {
		result <- pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			created, err := PublishTx(ctx, tx, c)
			if created && err == nil {
				return errors.New("accepted retry was inserted again")
			}
			return err
		})
	}()
	select {
	case <-barrier.reached:
	case <-ctx.Done():
		t.Fatal("retry did not reach initial lookup")
	}
	mustPublish(t, q, ctx, c)
	next := c
	next.ID = command(2).ID
	next.Revision = 2
	next.Operation = "remove"
	mustPublish(t, q, ctx, next)
	resume()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("previously accepted identical retry rejected: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("retry did not finish")
	}
	items := mustClaim(t, q, ctx, 10)
	if len(items) != 1 || items[0].ID != next.ID {
		t.Fatal("accepted retry replaced current intent")
	}
}
