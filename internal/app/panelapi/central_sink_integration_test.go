package panelapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type centralSinkQueryCount struct{ n atomic.Int64 }

func (q *centralSinkQueryCount) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	q.n.Add(1)
	return ctx
}
func (*centralSinkQueryCount) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func centralSinkDatabase(t *testing.T) (*pgxpool.Pool, context.Context, *centralSinkQueryCount) {
	t.Helper()
	file := os.Getenv("APADANA_TEST_DATABASE_URL_FILE")
	if file == "" {
		t.Skip("NOT_RUN: explicit private PostgreSQL fixture required")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		t.Fatal("unsafe private test DSN path")
	}
	info, e := os.Lstat(file)
	if e != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 4096 {
		t.Fatal("invalid private test DSN file")
	}
	raw, e := os.ReadFile(file)
	if e != nil {
		t.Fatal("private fixture unavailable")
	}
	defer clear(raw)
	cfg, e := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if e != nil || !regexp.MustCompile(`^apadana_go_test[A-Za-z0-9_]*$`).MatchString(cfg.ConnConfig.Database) {
		t.Fatal("refusing non-test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	cfg.MaxConns = 2
	cfg.MinConns = 0
	control, e := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if e != nil {
		t.Fatal("private control pool unavailable")
	}
	var entropy [16]byte
	if _, e = rand.Read(entropy[:]); e != nil {
		control.Close()
		t.Fatal("fixture entropy unavailable")
	}
	schema := "central_sink_" + hex.EncodeToString(entropy[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, e = control.Exec(ctx, `CREATE SCHEMA `+quoted); e != nil {
		control.Close()
		t.Fatal("private schema unavailable")
	}
	counter := new(centralSinkQueryCount)
	cfg.ConnConfig.Tracer = counter
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": schema, "timezone": "UTC", "application_name": "apadana-central-sink-test"}
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		_, _ = control.Exec(ctx, `DROP SCHEMA `+quoted)
		control.Close()
		t.Fatal("private test pool unavailable")
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		if !regexp.MustCompile(`^central_sink_[0-9a-f]{32}$`).MatchString(schema) {
			t.Error("unknown schema cleanup refused")
		} else if _, e := control.Exec(cleanup, `DROP SCHEMA `+quoted+` CASCADE`); e != nil {
			t.Error("private schema cleanup failed")
		}
		control.Close()
	})
	if e = postgres.Migrate(ctx, pool); e != nil {
		t.Fatal("actual private fixture migrations failed")
	}
	return pool, ctx, counter
}

func centralSinkAccountingSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool) [32]byte {
	t.Helper()
	h := sha256.New()
	for _, table := range []string{"accounting_lifetimes", "accounting_user_totals", "accounting_protocol_totals"} {
		var raw []byte
		if e := pool.QueryRow(ctx, `SELECT COALESCE(string_agg(row_text,E'\n' ORDER BY row_text),'') FROM (SELECT xmin::text||':'||to_jsonb(t)::text AS row_text FROM `+table+` t) records`).Scan(&raw); e != nil {
			t.Fatal("private accounting snapshot failed")
		}
		_, _ = h.Write([]byte(table))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(raw)
		clear(raw)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func TestPanelCentralSinkPGBatchBound(t *testing.T) {
	const node = "11111111-7777-4777-8777-111111111111"
	for _, n := range []int{33, 96, 97} {
		t.Run(fmt.Sprintf("batch%d", n), func(t *testing.T) {
			pool, ctx, queries := centralSinkDatabase(t)
			store := postgres.NewAccountingStore(pool)
			registrations := make([]postgres.CounterRegistration, n)
			samples := make([]accounting.Sample, n)
			var totalUp, totalDown int64
			for i := range n {
				lifetime := fmt.Sprintf("aaaaaaaa-7777-4777-8777-%012d", i+1)
				user := fmt.Sprintf("bbbbbbbb-7777-4777-8777-%012d", i+1)

				registrations[i] = postgres.CounterRegistration{Binding: postgres.CounterBinding{Lifetime: lifetime, NodeID: node, UserID: user, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}}
				up, down := int64(i+1)*11, int64(i+1)*17
				totalUp += up
				totalDown += down
				samples[i] = accounting.Sample{Lifetime: lifetime, Sequence: 2, UploadBytes: 100 + up, DownloadBytes: 200 + down}
			}
			registered, e := store.RegisterLifetimeBatch(ctx, registrations)
			if e != nil || len(registered) != n {
				t.Fatal("trusted real lifecycle registration failed")
			}
			for _, created := range registered {
				if !created {
					t.Fatal("fixture lifetime already existed")
				}
			}
			before := centralSinkAccountingSnapshot(t, ctx, pool)
			original := append([]accounting.Sample(nil), samples...)
			sink := &centralSink{node: node, store: store}
			queries.n.Store(0)
			receipts, e := sink.Deliver(ctx, node, samples)
			if n == 97 {
				if !errors.Is(e, ErrRuntime) || len(receipts) != 0 {
					t.Fatal("oversized sink batch not rejected before ingest")
				}
				if queries.n.Load() != 0 {
					t.Fatal("rejected oversized batch touched SQL")
				}
				if centralSinkAccountingSnapshot(t, ctx, pool) != before {
					t.Fatal("rejected batch changed checkpoints or credit")
				}
				return
			}
			if e != nil || len(receipts) != n {
				t.Fatal("valid concrete PG sink batch rejected", e)
			}
			if queries.n.Load() == 0 {
				t.Fatal("accepted concrete sink did not execute real PG")
			}
			for i, r := range receipts {
				if r.Sample != original[i] || samples[i] != original[i] {
					t.Fatal("committed receipt/sample mismatch")
				}
			}
			var up, down int64

			if e = pool.QueryRow(ctx, `SELECT COALESCE(sum(upload_bytes),0)::bigint,COALESCE(sum(download_bytes),0)::bigint FROM accounting_user_totals`).Scan(&up, &down); e != nil || up != totalUp || down != totalDown {
				t.Fatal("sink credit missing/uncommitted or baseline counted", e)
			}
			var updated int
			if e = pool.QueryRow(ctx, `SELECT count(*) FROM accounting_lifetimes WHERE sequence=2 AND NOT terminal`).Scan(&updated); e != nil || updated != n {
				t.Fatal("sink did not commit all checkpoints", e)
			}
			committed := centralSinkAccountingSnapshot(t, ctx, pool)
			receipts, e = sink.Deliver(ctx, node, original)
			if e != nil || len(receipts) != n {
				t.Fatal("exact committed replay failed", e)
			}
			for i, r := range receipts {
				if r.Sample != original[i] {
					t.Fatal("replay receipt no longer exact")
				}
			}
			if centralSinkAccountingSnapshot(t, ctx, pool) != committed {
				t.Fatal("exact replay double-credited or rewrote checkpoints")
			}
		})
	}
}
