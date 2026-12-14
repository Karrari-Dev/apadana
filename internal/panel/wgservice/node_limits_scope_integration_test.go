package wgservice

import (
	"slices"
	"testing"
	"time"
)

func TestNodeLimitsHeartbeatCoversOnlyLiveAndChangedUsersWithAFullSweep(t *testing.T) {
	f, s, count, _ := closeRemoteFixture(t)
	previous := nodeScopes
	nodeScopes = &nodeScopeSet{nodes: map[int64]*nodeScope{}}
	t.Cleanup(func() { nodeScopes = previous })
	names := func(t *testing.T, wantPartial bool) []string {
		t.Helper()
		rows, partial, err := s.NodeLimits(f.ctx, 2)
		if err != nil || partial != wantPartial {
			t.Fatalf("partial=%v err=%v, want partial=%v", partial, err, wantPartial)
		}
		out := make([]string, 0, len(rows))
		for _, row := range rows {
			out = append(out, row.Username)
		}
		return out
	}
	start, began := count.calls.Load(), time.Now()
	if got := names(t, false); len(got) != 400 {
		t.Fatalf("first heartbeat must carry the full set, got %d", len(got))
	}
	fullQueries, fullTime := count.calls.Load()-start, time.Since(began)
	start, began = count.calls.Load(), time.Now()
	if got := names(t, true); len(got) != 0 {
		t.Fatalf("an idle heartbeat carried %d users", len(got))
	}
	t.Logf("full heartbeat: %d queries %v; idle partial heartbeat: %d queries %v", fullQueries, fullTime, count.calls.Load()-start, time.Since(began))
	live := func(name, session string) {
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_live_sessions(node_id, protocol, session_id, username, connected_at) VALUES (2, 'anyconnect', $2, $1, now())`, name, session); err != nil {
			t.Fatal(err)
		}
	}
	live("rq100", "s100")
	if got := names(t, true); !slices.Equal(got, []string{"rq100"}) {
		t.Fatalf("a user who came online between heartbeats was not in the next one: %v", got)
	}
	live("rq200", "s200")
	if _, err := f.pool.Exec(f.ctx, `UPDATE user_accounts SET policy=jsonb_set(policy,'{volume_bytes}','1000') WHERE username='rq200'`); err != nil {
		t.Fatal(err)
	}
	rows, partial, err := s.NodeLimits(f.ctx, 2)
	if err != nil || !partial {
		t.Fatal(partial, err)
	}
	cut := false
	for _, row := range rows {
		if row.Username == "rq200" && !row.Open {
			cut = true
		}
	}
	if !cut {
		t.Fatalf("an online user over quota was not closed in the next heartbeat: %+v", rows)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE user_accounts SET revision=revision+1, policy=jsonb_set(policy,'{speed_kbps}','512') WHERE username='rq300'`); err != nil {
		t.Fatal(err)
	}
	got := names(t, true)
	if !slices.Contains(got, "rq300") || !slices.Contains(got, "rq100") || len(got) != 3 {
		t.Fatalf("an offline user's edit was not in the next heartbeat: %v", got)
	}
	if got = names(t, true); slices.Contains(got, "rq300") {
		t.Fatalf("an unchanged offline user was sent again: %v", got)
	}
	if _, err = f.pool.Exec(f.ctx, `DELETE FROM remote_live_sessions WHERE username='rq100'`); err != nil {
		t.Fatal(err)
	}
	if got = names(t, true); !slices.Contains(got, "rq100") {
		t.Fatalf("a user who just left fell out before the recent window: %v", got)
	}
	scope := nodeScopes.of(2)
	scope.mu.Lock()
	scope.lastFull = scope.lastFull.Add(-nodeSweep)
	scope.mu.Unlock()
	if got = names(t, false); len(got) != 400 {
		t.Fatalf("the 25 s sweep did not carry the full set: %d", len(got))
	}
}
