package postgres

import (
	"context"
	"errors"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"github.com/jackc/pgx/v5"
)

func TestAccountingBatchRegistrationValidationBeforeDatabase(t *testing.T) {
	ctx := context.Background()
	s := NewAccountingStore(nil)
	for _, r := range [][]CounterRegistration{nil, {{Binding: counterBinding("a"), Baseline: accountingBaseline("a")}}, make([]CounterRegistration, 257)} {
		if _, err := s.RegisterLifetimeBatch(ctx, r); !errors.Is(err, accounting.ErrInvalid) {
			t.Fatal(err)
		}
	}
}

func TestAccountingRegistrationJoinsOutboxTransaction(t *testing.T) {
	pool, ctx := database(t)
	s := NewAccountingStore(pool)
	r := CounterRegistration{counterBinding("joined-counter"), accountingBaseline("joined-counter")}
	c := command(77)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterLifetimeBatchTx(ctx, tx, []CounterRegistration{r}); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err = PublishTx(ctx, tx, c); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var counters, commands int
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM accounting_lifetimes),(SELECT count(*) FROM sync_commands)`).Scan(&counters, &commands); err != nil || counters != 0 || commands != 0 {
		t.Fatal("caller rollback left partial domain/outbox", err)
	}
	if err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := s.RegisterLifetimeBatchTx(ctx, tx, []CounterRegistration{r}); err != nil {
			return err
		}
		_, err := PublishTx(ctx, tx, c)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM accounting_lifetimes),(SELECT count(*) FROM sync_commands)`).Scan(&counters, &commands); err != nil || counters != 1 || commands != 1 {
		t.Fatal("caller commit incomplete", err)
	}
}

func TestAccountingBatchRegistrationAtomicAndIdempotent(t *testing.T) {
	pool, ctx := database(t)
	s := NewAccountingStore(pool)
	a, b := counterBinding("batch-a"), counterBinding("batch-b")
	b.UserID = accountingOtherUser
	in := []CounterRegistration{{a, accountingBaseline(a.Lifetime)}, {b, accountingBaseline(b.Lifetime)}}
	created, err := s.RegisterLifetimeBatch(ctx, in)
	if err != nil || len(created) != 2 || !created[0] || !created[1] {
		t.Fatal("register batch", err)
	}
	if total := accountingTotals(t, pool, ctx, a.UserID, ""); total != (accounting.Credit{}) {
		t.Fatal("baseline credited")
	}
	samples := []accounting.Sample{{Lifetime: a.Lifetime, Sequence: 2, UploadBytes: 110, DownloadBytes: 220}, {Lifetime: b.Lifetime, Sequence: 2, UploadBytes: 130, DownloadBytes: 240}}
	if _, err = s.IngestBatch(ctx, testNode, samples); err != nil {
		t.Fatal(err)
	}
	created, err = s.RegisterLifetimeBatch(ctx, in)
	if err != nil || created[0] || created[1] {
		t.Fatal("replay registration", err)
	}
	if got := accountingCheckpoint(t, pool, ctx, a.Lifetime); got != samples[0] {
		t.Fatal("replay rewound")
	}
	c := CounterRegistration{counterBinding("batch-c"), accountingBaseline("batch-c")}
	bad := in[0]
	bad.Binding.UserID = b.UserID
	if _, err = s.RegisterLifetimeBatch(ctx, []CounterRegistration{c, bad}); !errors.Is(err, ErrCounterBindingConflict) {
		t.Fatal("conflict", err)
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM accounting_lifetimes WHERE lifetime='batch-c'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial registration committed", err)
	}
	if _, err = s.RegisterLifetimeBatch(ctx, []CounterRegistration{in[0], in[0]}); !errors.Is(err, accounting.ErrInvalid) {
		t.Fatal("duplicate lifetime", err)
	}
}
