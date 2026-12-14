package journal

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

func editCommand(revision int64) command.Command {
	c := sampleCommand()
	c.ID = fmt.Sprintf("33333333-3333-3333-3333-%012d", revision)
	c.Revision = revision
	return c
}

func inboxRows(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM inbox`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func runEdits(t *testing.T, s *Store, edits int, compact bool) int {
	t.Helper()
	ctx := context.Background()
	most := 0
	for i := int64(1); i <= int64(edits); i++ {
		c := editCommand(i)
		if _, err := s.Reserve(ctx, c); err != nil {
			t.Fatal(i, err)
		}
		if i%3 != 0 {
			if _, err := s.Complete(ctx, c); err != nil {
				t.Fatal(i, err)
			}
		}
		if compact {
			if _, err := s.Compact(ctx, time.Now().Add(time.Second), 100); err != nil {
				t.Fatal(err)
			}
		}
		most = max(most, inboxRows(t, s))
	}
	return most
}

func TestCompactKeepsTheInboxBoundedAndRefusesReplay(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	if most := runEdits(t, s, 30, true); most > 2 {
		t.Fatalf("the inbox reached %d rows with compaction", most)
	}
	ctx := context.Background()
	if _, err := s.Reserve(ctx, editCommand(5)); !errors.Is(err, ErrStale) {
		t.Fatalf("a compacted command was not refused as stale: %v", err)
	}
	current := editCommand(30)
	receipt, err := s.Complete(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Reserve(ctx, current)
	if err != nil || again.Receipt == nil || again.Receipt.CommandID != receipt.CommandID {
		t.Fatalf("the current command did not ack idempotently: %+v %v", again, err)
	}
	if n, err := s.Compact(ctx, time.Now().Add(time.Second), 100); err != nil || n != 0 || inboxRows(t, s) != 1 {
		t.Fatalf("the highwater command was compacted: %d %v rows=%d", n, err, inboxRows(t, s))
	}
}

func TestCompactLeavesRecentReceipts(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	runEdits(t, s, 6, false)
	if n, err := s.Compact(context.Background(), time.Now().Add(-time.Hour), 100); err != nil || n != 1 {
		t.Fatalf("only the superseded command may go before the cutoff: %d %v", n, err)
	}
}

func TestNoCompactionControlGrows(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	if most := runEdits(t, s, 30, false); most != 30 {
		t.Fatalf("control: the inbox held %d rows, expected 30", most)
	}
}
