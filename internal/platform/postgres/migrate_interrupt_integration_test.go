package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/db/migrations"
)

func TestMigrateCutHalfwayFinishesOnTheNextRunAndRunsEachFileOnceInOrder(t *testing.T) {
	pool, ctx := databaseEmpty(t)
	entries, err := migrations.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	cut, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- Migrate(cut, pool) }()
	applied := 0
	for applied < 5 {
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied)
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err = <-done; err == nil {
		t.Fatal("the cut run finished before the cut")
	}
	var partial int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&partial); err != nil || partial >= len(entries) {
		t.Fatalf("cut run left %d of %d (%v)", partial, len(entries), err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) { defer wg.Done(); errs[i] = Migrate(ctx, pool) }(i)
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("rerun after a cut: %v %v", errs[0], errs[1])
	}
	rows, err := pool.Query(ctx, `SELECT name FROM schema_migrations ORDER BY applied_at, name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err = rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	rows.Close()
	if len(names) != len(entries) {
		t.Fatalf("recorded %d of %d", len(names), len(entries))
	}
	for i, e := range entries {
		if names[i] != e.Name {
			t.Fatalf("position %d ran %s, manifest has %s", i, names[i], e.Name)
		}
	}
	if err = CheckMigrations(ctx, pool); err != nil {
		t.Fatal(err)
	}
	t.Logf("cut after %d of %d, rerun completed all %d once in order", partial, len(entries), len(names))
}
