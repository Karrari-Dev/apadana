package journal

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

func policyEditFixture(t *testing.T, s *Store, old command.Command, p wgpolicy.Snapshot, n int) command.Command {
	t.Helper()
	c := old
	c.ID = fmt.Sprintf("a1a1a1a1-a1a1-41a1-81a1-%012d", n)
	c.Revision++
	var payload map[string]json.RawMessage
	_ = json.Unmarshal(c.Payload, &payload)
	payload["policy"] = p.Canonical()
	c.Payload, _ = json.Marshal(payload)
	c, d, e := command.Canonicalize(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO inbox(command_id,resource_id,generation,revision,operation,digest,state) VALUES(?,?,?,?,?,?,'pending')`, []any{c.ID, c.ResourceID, c.Generation, c.Revision, c.Operation, d}},
		{`UPDATE inbox SET state='superseded' WHERE command_id=?`, []any{old.ID}},
		{`UPDATE resource_highwater SET command_id=?,revision=?,digest=? WHERE resource_id=?`, []any{c.ID, c.Revision, d, c.ResourceID}},
		{`INSERT INTO peer_command_bindings(command_id,resource_id,generation) VALUES(?,?,?)`, []any{c.ID, c.ResourceID, c.Generation}},
		{`INSERT INTO counter_command_bindings(command_id,lifetime) SELECT ?,lifetime FROM counter_command_bindings WHERE command_id=?`, []any{c.ID, old.ID}},
	} {
		if _, e = s.db.Exec(q.sql, q.args...); e != nil {
			t.Fatal(e)
		}
	}
	return c
}

func journalCount(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func journalDump(t *testing.T, s *Store, query string) string {
	t.Helper()
	rows, err := s.db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := ""
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out += fmt.Sprintf("%v\n", vals)
	}
	return out
}

func runPolicyEdits(t *testing.T, compact bool) (*Store, []command.Command, int, int) {
	t.Helper()
	ctx := context.Background()
	s, c, b, p := policyFixture(t)
	if _, e := s.RegisterPolicy(ctx, c, peerIdentity, b, p); e != nil {
		t.Fatal(e)
	}
	if e := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 20}}, 1000); e != nil {
		t.Fatal(e)
	}
	cmds := []command.Command{c}
	mostInbox, mostPolicy := 0, 0
	spec := p.Spec()
	spec.KnownSpentUpload = 20
	for n := 2; n <= 20; n++ {
		spec.Revision = int64(n)
		next, e := wgpolicy.New(spec)
		if e != nil {
			t.Fatal(e)
		}
		cmd := policyEditFixture(t, s, cmds[len(cmds)-1], next, n)
		if _, e = s.RegisterPolicy(ctx, cmd, peerIdentity, b, next); e != nil {
			t.Fatal(n, e)
		}
		cmds = append(cmds, cmd)
		if compact {
			if _, e = s.Compact(ctx, time.Now().Add(time.Second), 100); e != nil {
				t.Fatal(e)
			}
		}
		mostInbox = max(mostInbox, journalCount(t, s, "inbox"))
		mostPolicy = max(mostPolicy, journalCount(t, s, "wireguard_policy_commands"))
	}
	return s, cmds, mostInbox, mostPolicy
}

func TestCompactBoundsPolicyHistoryAndKeepsMetersAndFirstUse(t *testing.T) {
	s, cmds, mostInbox, mostPolicy := runPolicyEdits(t, false)
	if mostInbox < 19 || mostPolicy < 19 {
		t.Fatalf("control: history did not grow (inbox %d, policy %d)", mostInbox, mostPolicy)
	}
	meters := journalDump(t, s, `SELECT * FROM policy_user_meters ORDER BY user_id`)
	totals := journalDump(t, s, `SELECT * FROM observed_user_totals ORDER BY 1`)
	first := journalDump(t, s, `SELECT * FROM first_use_evidence ORDER BY user_id`)
	if first == "" {
		t.Fatal("fixture recorded no first-use evidence")
	}
	ctx := context.Background()
	if _, err := s.Compact(ctx, time.Now().Add(time.Second), 1000); err != nil {
		t.Fatal(err)
	}
	if got := journalCount(t, s, "wireguard_policy_commands"); got > 3 {
		t.Fatalf("after compaction %d policy commands remain", got)
	}
	if got := journalCount(t, s, "inbox"); got > 3 {
		t.Fatalf("after compaction %d inbox rows remain", got)
	}
	if journalDump(t, s, `SELECT * FROM policy_user_meters ORDER BY user_id`) != meters || journalDump(t, s, `SELECT * FROM observed_user_totals ORDER BY 1`) != totals {
		t.Fatal("compaction changed a meter or observed total")
	}
	if journalDump(t, s, `SELECT * FROM first_use_evidence ORDER BY user_id`) != first {
		t.Fatal("compaction changed first-use evidence")
	}
	before := journalCount(t, s, "wireguard_policy_commands")
	var payload map[string]json.RawMessage
	_ = json.Unmarshal(cmds[5].Payload, &payload)
	old, err := wgpolicy.Decode(payload["policy"])
	if err != nil {
		t.Fatal(err)
	}
	b := CounterBinding{Lifetime: testLifetime, NodeID: testNode, UserID: otherNode, ResourceID: cmds[5].ResourceID, Generation: 1, Protocol: "wireguard"}
	if _, err = s.RegisterPolicy(ctx, cmds[5], peerIdentity, b, old); err == nil {
		t.Fatalf("a compacted policy command replay was accepted: %v", err)
	}
	if journalCount(t, s, "wireguard_policy_commands") != before {
		t.Fatal("a refused replay wrote a policy command")
	}
	if _, err := s.db.Exec(`DELETE FROM wireguard_policy_commands WHERE command_id=?`, cmds[len(cmds)-1].ID); err == nil {
		t.Fatal("a policy command was deleted outside compaction")
	}
}

func TestCompactAfterEveryPolicyEditStaysBounded(t *testing.T) {
	_, _, mostInbox, mostPolicy := runPolicyEdits(t, true)
	if mostInbox > 3 || mostPolicy > 3 {
		t.Fatalf("history grew with compaction (inbox %d, policy %d)", mostInbox, mostPolicy)
	}
}
