package nodesvc

import (
	"fmt"
	"testing"
)

func TestUnchangedHeartbeatRewritesNoLiveRow(t *testing.T) {
	pool, ctx := proofPool(t)
	usageNode(t, ctx, pool)
	s, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]LiveSession, 0, 60)
	for i := range 50 {
		rows = append(rows, LiveSession{Protocol: "openvpn", SessionID: fmt.Sprintf("10x71x0x%d", i), Username: fmt.Sprintf("user%02d", i), Connected: 1796690000, RX: int64(i), TX: int64(i)})
	}
	for i := range 10 {
		rows = append(rows, LiveSession{Protocol: "anyconnect", SessionID: fmt.Sprintf("%d", 100+i), Username: fmt.Sprintf("user%02d", i), Connected: 1796690000})
	}
	versions := func(table, key string) map[string]string {
		t.Helper()
		out := map[string]string{}
		q, err := pool.Query(ctx, `SELECT `+key+`, xmin::text FROM `+table+` WHERE node_id=3`)
		if err != nil {
			t.Fatal(err)
		}
		defer q.Close()
		for q.Next() {
			var k, x string
			if err := q.Scan(&k, &x); err != nil {
				t.Fatal(err)
			}
			out[k] = x
		}
		return out
	}
	const liveKey, sessionKey = "protocol||':'||session_id", "username||':'||sessions"
	if err = s.replaceLive(ctx, 3, rows, nil); err != nil {
		t.Fatal(err)
	}
	live, counts := versions("remote_live_sessions", liveKey), versions("remote_sessions", sessionKey)
	if len(live) != 60 || len(counts) != 50 {
		t.Fatalf("first heartbeat stored %d live rows and %d counts", len(live), len(counts))
	}
	if err = s.replaceLive(ctx, 3, rows, nil); err != nil {
		t.Fatal(err)
	}
	rewritten := 0
	for k, x := range versions("remote_live_sessions", liveKey) {
		if live[k] != x {
			rewritten++
		}
	}
	for k, x := range versions("remote_sessions", sessionKey) {
		if counts[k] != x {
			rewritten++
		}
	}
	if rewritten != 0 {
		t.Fatalf("an unchanged heartbeat rewrote %d rows", rewritten)
	}
	next := append([]LiveSession(nil), rows[1:]...)
	next[0].RX = 999
	if err = s.replaceLive(ctx, 3, next, nil); err != nil {
		t.Fatal(err)
	}
	after := versions("remote_live_sessions", liveKey)
	if _, ok := after["openvpn:10x71x0x0"]; ok || len(after) != 59 {
		t.Fatalf("a closed session was kept: %d rows", len(after))
	}
	changed := 0
	for k, x := range after {
		if live[k] != x {
			changed++
		}
	}
	if changed != 1 || after["openvpn:10x71x0x1"] == live["openvpn:10x71x0x1"] {
		t.Fatalf("expected only the session with new bytes to be written, got %d", changed)
	}
	sessions := versions("remote_sessions", sessionKey)
	if _, ok := sessions["user00:2"]; ok {
		t.Fatal("the session count did not follow the closed session")
	}
	if _, ok := sessions["user00:1"]; !ok {
		t.Fatalf("user00 lost its remaining session count: %v", sessions)
	}
	if err = s.replaceLive(ctx, 3, nil, []string{"openvpn"}); err != nil {
		t.Fatal(err)
	}
	left := versions("remote_live_sessions", liveKey)
	if len(left) != 10 {
		t.Fatalf("a partial report for openvpn touched other protocols: %d rows left", len(left))
	}
	if _, ok := versions("remote_sessions", sessionKey)["user20:1"]; ok {
		t.Fatal("a user with no live session kept a count")
	}
	if err = s.replaceLive(ctx, 3, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(versions("remote_live_sessions", liveKey)) != 0 || len(versions("remote_sessions", sessionKey)) != 0 {
		t.Fatal("an empty full report left rows behind")
	}
}
