package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
)

func historyCount(t *testing.T, f *wgServicePGFixture, table string) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func historyEdits(t *testing.T, f *wgServicePGFixture, a users.Account, from, n int, compact bool) (users.Account, []int) {
	t.Helper()
	var sizes []int
	for i := range n {
		speed := int64(1000 + from + i)
		r := mutationChange(t, f, a, mutationOperation(from+i), ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}}})
		a = r.Account
		f.complete(t, wgServicePGNodeOne)
		if compact {
			if _, err := postgres.CompactWireGuardHistory(f.ctx, f.pool, 0); err != nil {
				t.Fatal("compaction failed", err)
			}
		}
		sizes = append(sizes, historyCount(t, f, "sync_commands"))
	}
	return a, sizes
}

func TestWireGuardHistoryStaysBoundedAcrossEdits(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	a, sizes := historyEdits(t, f, a, 900, 30, true)
	for i, n := range sizes {
		if n > 2 {
			t.Fatalf("after edit %d the command history held %d rows", i+1, n)
		}
	}
	if ops, policies := historyCount(t, f, "wireguard_operations"), historyCount(t, f, "wireguard_policy_commands"); ops > 2 || policies > 2 {
		t.Fatalf("operations %d and policy commands %d grew with the edits", ops, policies)
	}
	p := f.peer(t, a, wgServicePGNodeOne)
	managedAssertPolicy(t, p, 1000+900+29, 1000000)
	before := p
	speed := int64(4321)
	r := mutationChange(t, f, a, mutationOperation(990), ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}}})
	f.complete(t, wgServicePGNodeOne)
	after := f.peer(t, r.Account, wgServicePGNodeOne)
	managedAssertPolicy(t, after, speed, 1000000)
	if after.PublicKey != before.PublicKey || after.Generation != before.Generation || after.Revision != before.Revision+1 {
		t.Fatal("an edit after compaction changed the peer identity")
	}
	replay, err := f.service.Change(f.ctx, f.token, mutationOperation(990), a.ID, a.Revision, ChangeInput{Policy: users.PolicyChange{SpeedKbps: users.Field[*int64]{Present: true, Value: &speed}}})
	if err != nil || !replay.Replay {
		t.Fatal("the latest operation no longer replays after compaction", err)
	}
	if n, err := postgres.CompactWireGuardHistory(f.ctx, f.pool, postgres.WireGuardHistoryKeep); err != nil || n != 0 {
		t.Fatalf("the retention window removed %d fresh rows (%v)", n, err)
	}
}

func TestWireGuardHistoryGrowsWithoutCompaction(t *testing.T) {
	f := managedPG(t)
	a := f.create(t, managedFiniteInput()).Account
	f.complete(t, wgServicePGNodeOne)
	_, sizes := historyEdits(t, f, a, 900, 10, false)
	if sizes[len(sizes)-1] != 11 {
		t.Fatalf("expected one command per edit without compaction, got %v", sizes)
	}
}

func TestWireGuardHistoryRefusesDirectDeletes(t *testing.T) {
	f := managedPG(t)
	f.create(t, managedFiniteInput())
	f.complete(t, wgServicePGNodeOne)
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM wireguard_policy_commands`); err == nil {
		t.Fatal("a policy command was deleted outside compaction")
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM sync_commands`); err == nil {
		t.Fatal("a managed command was deleted outside compaction")
	}
}
