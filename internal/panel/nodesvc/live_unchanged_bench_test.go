package nodesvc

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkUnchangedLiveHeartbeat(b *testing.B) {
	pool, ctx := proofPool(b)
	usageNode(b, ctx, pool)
	s, err := New(pool)
	if err != nil {
		b.Fatal(err)
	}
	rows := make([]LiveSession, 0, 400)
	for i := range 400 {
		rows = append(rows, LiveSession{Protocol: "openvpn", SessionID: fmt.Sprintf("10x71x0x%d", i), Username: fmt.Sprintf("user%03d", i), Connected: 1796690000, RX: int64(i), TX: int64(i)})
	}
	if err = s.replaceLive(ctx, 3, rows, nil); err != nil {
		b.Fatal(err)
	}
	writes := func() (rows int64, wal int64) {
		time.Sleep(1500 * time.Millisecond)
		if err := pool.QueryRow(ctx, `SELECT coalesce(sum(n_tup_ins+n_tup_upd+n_tup_del),0)::bigint, (pg_current_wal_insert_lsn()-'0/0'::pg_lsn)::bigint FROM pg_stat_user_tables WHERE relname IN ('remote_live_sessions','remote_sessions')`).Scan(&rows, &wal); err != nil {
			b.Fatal(err)
		}
		return
	}
	r0, w0 := writes()
	b.ResetTimer()
	for range b.N {
		if err = s.replaceLive(ctx, 3, rows, nil); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	r1, w1 := writes()
	b.ReportMetric(float64(r1-r0)/float64(b.N), "rowwrites/op")
	b.ReportMetric(float64(w1-w0)/float64(b.N), "walbytes/op")
}
