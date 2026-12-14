package wgservice

import (
	"testing"
	"time"
)

func closedCommands(t *testing.T, f *wgServicePGFixture) string {
	var out string
	if err := f.pool.QueryRow(f.ctx, `SELECT COALESCE(string_agg(payload->>'username' || ':' || (payload->>'open'), ',' ORDER BY payload->>'username'),'') FROM node_commands WHERE node_id=2 AND kind='account'`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func closeRemoteRun(t *testing.T, batched bool) (string, float64, float64) {
	f, s, count, names := closeRemoteFixture(t)
	pass := func() {
		if batched {
			s.CloseRemoteUsers(f.ctx, 2, names)
			return
		}
		for _, name := range names {
			s.CloseRemote(f.ctx, 2, name)
		}
	}
	pass()
	queued := closedCommands(t, f)
	if _, err := f.pool.Exec(f.ctx, `UPDATE node_commands SET acked_at=now() WHERE node_id=2`); err != nil {
		t.Fatal(err)
	}
	beats := 5
	count.calls.Store(0)
	start := time.Now()
	for range beats {
		pass()
	}
	took := time.Since(start)
	if again := closedCommands(t, f); again != queued {
		t.Fatalf("steady passes queued more: %s", again)
	}
	return queued, float64(count.calls.Load()) / float64(beats) * 30, float64(took.Milliseconds()) / float64(beats) * 30
}

func TestBatchedRemoteCloseQueuesTheSameCommandsWithFewerQueries(t *testing.T) {
	want := "rq010:false,rq020:false,rq030:false,rq040:false,rq050:false"
	oldQueued, oldCalls, oldMs := closeRemoteRun(t, false)
	newQueued, newCalls, newMs := closeRemoteRun(t, true)
	t.Logf("400 assigned users, heartbeat every 2 s: per-user %.0f statements/min %.0f ms/min, batched %.0f statements/min %.0f ms/min", oldCalls, oldMs, newCalls, newMs)
	if oldQueued != want {
		t.Fatalf("control: per-user close queued %q, want %q", oldQueued, want)
	}
	if newQueued != want {
		t.Fatalf("batched close queued %q, want %q", newQueued, want)
	}
	if newCalls*10 > oldCalls {
		t.Fatalf("batched close ran %.0f statements/min against %.0f", newCalls, oldCalls)
	}
}
