package wgservice

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/panel/l2tpaccess"
	"apadana.local/apadana/internal/panel/ocservaccess"
	"apadana.local/apadana/internal/panel/ovpnaccess"
)

const splitRemoteLateral = `LEFT JOIN LATERAL (
 SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0))),0) AS up,
        COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))),0) AS down
 FROM (SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id=u.resource_id
       UNION ALL
       SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id IS NULL AND username=u.username) r
 LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id
) remote ON true`

const orRemoteLateral = `LEFT JOIN LATERAL (
 SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0))),0) AS up,
        COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))),0) AS down
 FROM remote_usage r
 LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id
 WHERE r.owner_id=u.resource_id OR (r.owner_id IS NULL AND r.username=u.username)
) remote ON true`

type pageCompare struct {
	t              *testing.T
	pool           *pgxpool.Pool
	pages          int
	split, control time.Duration
}

func (c *pageCompare) all(ctx context.Context, sql string, args []any) (string, time.Duration) {
	start := time.Now()
	var out strings.Builder
	for i := 0; i < 10; i++ {
		out.Reset()
		rows, err := c.pool.Query(ctx, sql, args...)
		if err != nil {
			c.t.Fatal(err)
		}
		for rows.Next() {
			values, err := rows.Values()
			if err != nil {
				c.t.Fatal(err)
			}
			for j, v := range values {
				if rows.FieldDescriptions()[j].Name == "qa_sampled_now_unix" {
					continue
				}
				fmt.Fprint(&out, v, "|")
			}
			out.WriteString("\n")
		}
		rows.Close()
	}
	return out.String(), time.Since(start) / 10
}

func (c *pageCompare) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "remote ON true") {
		if !strings.Contains(sql, splitRemoteLateral) {
			c.t.Fatalf("page query lacks the split remote sum")
		}
		const sampleClock = "EXTRACT(EPOCH FROM clock_timestamp())::bigint,"
		if strings.Count(sql, sampleClock) != 1 {
			c.t.Fatal("page query must expose one sampling clock")
		}
		split := strings.Replace(sql, sampleClock, "EXTRACT(EPOCH FROM clock_timestamp())::bigint AS qa_sampled_now_unix,", 1)
		control := strings.Replace(split, splitRemoteLateral, orRemoteLateral, 1)
		got, took := c.all(ctx, split, args)
		want, controlTook := c.all(ctx, control, args)
		if got != want || got == "" {
			c.t.Fatalf("split remote sum differs:\n%s\ncontrol:\n%s", got, want)
		}
		c.pages++
		c.split += took
		c.control += controlTook
	}
	return c.pool.Query(ctx, sql, args...)
}

func TestEnforcePagesSumRemoteUsageThroughIndexesAndMatchTheOrForm(t *testing.T) {
	f := benchDataset(t)
	live := map[string]accounting.Credit{}
	for _, stage := range []string{"without statistics", "after ANALYZE"} {
		if stage == "after ANALYZE" {
			if _, err := f.pool.Exec(f.ctx, `ANALYZE`); err != nil {
				t.Fatal(err)
			}
		}
		for _, protocol := range []string{"openvpn", "anyconnect", "l2tp"} {
			c := &pageCompare{t: t, pool: f.pool}
			var count int
			var err error
			switch protocol {
			case "openvpn":
				err = ovpnaccess.EnforceRemote(f.ctx, c, func(_ context.Context, a []ovpnaccess.Account) error { count = len(a); return nil })
			case "anyconnect":
				err = ocservaccess.EnforceRemote(f.ctx, c, live, func(_ context.Context, a []ocservaccess.Account) error { count = len(a); return nil })
			case "l2tp":
				err = l2tpaccess.EnforceRemote(f.ctx, c, live, func(_ context.Context, a []l2tpaccess.Account) error { count = len(a); return nil })
			}
			if err != nil || count < 400 || c.pages < 7 {
				t.Fatalf("%s: %v, %d accounts in %d pages", protocol, err, count, c.pages)
			}
			if stage == "after ANALYZE" && c.split >= c.control {
				t.Fatalf("%s: split %v is not faster than the OR form %v", protocol, c.split, c.control)
			}
			t.Logf("%s %s: %d pages, split %.2f ms/page, OR form %.2f ms/page", stage, protocol, c.pages,
				float64(c.split.Microseconds())/1000/float64(c.pages), float64(c.control.Microseconds())/1000/float64(c.pages))
		}
	}
}
