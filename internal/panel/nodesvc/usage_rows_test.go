package nodesvc

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type statementCount struct {
	calls, written atomic.Int64
}

func (c *statementCount) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.calls.Add(1)
	return ctx
}

func (c *statementCount) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.CommandTag.Insert() || data.CommandTag.Update() || data.CommandTag.Delete() {
		c.written.Add(data.CommandTag.RowsAffected())
	}
}

func countedPool(t *testing.T) (*pgxpool.Pool, *statementCount, context.Context) {
	base, ctx := proofPool(t)
	cfg := base.Config()
	count := &statementCount{}
	cfg.ConnConfig.Tracer = count
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, count, ctx
}

func usageNode(t testing.TB, ctx context.Context, pool *pgxpool.Pool) string {
	secret := strings.Repeat("d", 64)
	sum := HashSecret(secret)
	if _, err := pool.Exec(ctx, `INSERT INTO user_locations(id, node_id, name, is_main) VALUES
		(1, '11111111-1111-4111-8111-111111111111', 'panel', true),
		(3, '33333333-3333-4333-8333-333333333333', 'edge', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash)
		VALUES (3, '127.0.0.1', 9, 'a', 'active', '{l2tp}', $1)`, sum[:]); err != nil {
		t.Fatal(err)
	}
	return secret
}

func usageTable(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	var out string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(string_agg(format('%s %s %s %s %s', username, upload_bytes, download_bytes, upload_mark, download_mark), ',' ORDER BY username),'') FROM remote_usage WHERE node_id=3`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRepeatedUsageReportWritesNothingAndKeepsTotals(t *testing.T) {
	pool, count, ctx := countedPool(t)
	secret := usageNode(t, ctx, pool)
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	upload := map[string][2]int64{}
	for i := range 400 {
		upload[fmt.Sprintf("u%03d", i)] = [2]int64{int64(1000 + i), int64(5000 + i)}
	}
	if _, err = svc.Heartbeat(ctx, secret, Heartbeat{Light: true, Upload: upload}); err != nil {
		t.Fatal(err)
	}
	first := usageTable(t, ctx, pool)
	beats := 30
	count.calls.Store(0)
	count.written.Store(0)
	start := time.Now()
	for range beats {
		if _, err = svc.Heartbeat(ctx, secret, Heartbeat{Light: true, Upload: upload}); err != nil {
			t.Fatal(err)
		}
	}
	took := time.Since(start)
	perMinute := 30.0
	t.Logf("400 unchanged rows, one node, light beat every 2 s: %.0f statements/min, %.0f ms/min, %.0f rows written/min",
		float64(count.calls.Load())/float64(beats)*perMinute, float64(took.Milliseconds())/float64(beats)*perMinute, float64(count.written.Load())/float64(beats)*perMinute)
	if got := usageTable(t, ctx, pool); got != first {
		t.Fatalf("unchanged report moved totals")
	}
	if count.written.Load() > int64(beats) {
		t.Fatalf("unchanged reports wrote %d rows", count.written.Load())
	}
	upload["u001"] = [2]int64{1101, 5001}
	upload["u002"] = [2]int64{10, 5002}
	if _, err = svc.Heartbeat(ctx, secret, Heartbeat{Light: true, Upload: upload}); err != nil {
		t.Fatal(err)
	}
	var one, two string
	if err = pool.QueryRow(ctx, `SELECT format('%s %s %s %s', upload_bytes, download_bytes, upload_mark, download_mark) FROM remote_usage WHERE node_id=3 AND username='u001'`).Scan(&one); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT format('%s %s %s %s', upload_bytes, download_bytes, upload_mark, download_mark) FROM remote_usage WHERE node_id=3 AND username='u002'`).Scan(&two); err != nil {
		t.Fatal(err)
	}
	if one != "1101 5001 1101 5001" || two != "1002 5002 10 5002" {
		t.Fatalf("changed rows %q %q", one, two)
	}
}

func TestSameRowWithNewOwnerOrCountIsNotUnchanged(t *testing.T) {
	row := usageRow{found: true, up: 10, down: 20, markUp: 10, markDown: 20, owner: ""}
	if !row.unchangedBy("", 10, 20) {
		t.Fatal("identical report is a change")
	}
	for _, c := range []struct {
		owner    string
		up, down int64
	}{{"11111111-1111-4111-8111-111111111111", 10, 20}, {"", 11, 20}, {"", 10, 5}, {"", 9, 20}} {
		if row.unchangedBy(c.owner, c.up, c.down) {
			t.Fatalf("%+v counted as unchanged", c)
		}
	}
	if (usageRow{}).unchangedBy("", 0, 0) {
		t.Fatal("a missing row counted as unchanged")
	}
}
