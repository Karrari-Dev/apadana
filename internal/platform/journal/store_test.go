package journal

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

const testNode = "11111111-1111-1111-1111-111111111111"
const otherNode = "22222222-2222-2222-2222-222222222222"

func sampleCommand() command.Command {
	return command.Command{ID: "33333333-3333-3333-3333-333333333333", NodeID: testNode,
		ResourceID: "44444444-4444-4444-4444-444444444444", Generation: 1, Revision: 1,
		Operation: "ensure", Payload: []byte(`{"credential":"DO-NOT-PERSIST-PAYLOAD-453193","value":1e2}`)}
}

func openTest(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(context.Background(), dir, testNode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestReserveCompleteReplayAndReopen(t *testing.T) {
	ctx, dir, c := context.Background(), privateTempDir(t), sampleCommand()
	s := openTest(t, dir)
	r, err := s.Reserve(ctx, c)
	if err != nil || r.NeedsReconcile || r.Receipt != nil {
		t.Fatalf("fresh: %+v %v", r, err)
	}
	_, digest, _ := command.Canonicalize(c)
	if r.CommandID != c.ID || !bytes.Equal(r.Digest, digest) {
		t.Fatal("wrong reservation identity")
	}
	r, err = s.Reserve(ctx, c)
	if err != nil || !r.NeedsReconcile || r.Receipt != nil {
		t.Fatalf("pending replay: %+v %v", r, err)
	}
	receipt, err := s.Complete(ctx, c)
	if err != nil || receipt.CommandID != c.ID || receipt.NodeID != testNode || receipt.CompletedAt.IsZero() || !bytes.Equal(receipt.Digest, digest) {
		t.Fatalf("receipt: %+v %v", receipt, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, dir)
	r, err = s.Reserve(ctx, c)
	if err != nil || r.NeedsReconcile || r.Receipt == nil || !reflect.DeepEqual(*r.Receipt, receipt) {
		t.Fatalf("completed replay: %+v %v", r, err)
	}
	again, err := s.Complete(ctx, c)
	if err != nil || !reflect.DeepEqual(again, receipt) {
		t.Fatalf("duplicate complete: %+v %v", again, err)
	}
}

func TestPendingReopensForReconcile(t *testing.T) {
	dir, c := privateTempDir(t), sampleCommand()
	s := openTest(t, dir)
	if _, err := s.Reserve(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, dir)
	r, err := s.Reserve(context.Background(), c)
	if err != nil || !r.NeedsReconcile || r.Receipt != nil {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestVersionFenceAndTombstone(t *testing.T) {
	ctx, s, old := context.Background(), openTest(t, privateTempDir(t)), sampleCommand()
	if _, err := s.Reserve(ctx, old); err != nil {
		t.Fatal(err)
	}
	remove := old
	remove.ID = "55555555-5555-5555-5555-555555555555"
	remove.Revision = 2
	remove.Operation = "remove"
	if _, err := s.Reserve(ctx, remove); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, old); !errors.Is(err, ErrStale) {
		t.Fatalf("old completion: %v", err)
	}
	if _, err := s.Reserve(ctx, old); !errors.Is(err, ErrStale) {
		t.Fatalf("old reserve: %v", err)
	}
	if _, err := s.Complete(ctx, remove); err != nil {
		t.Fatal(err)
	}
	conflict := remove
	conflict.ID = "66666666-6666-6666-6666-666666666666"
	conflict.Operation = "ensure"
	if _, err := s.Reserve(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("same version: %v", err)
	}
	next := conflict
	next.Generation = 2
	next.Revision = 1
	if _, err := s.Reserve(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, next); err != nil {
		t.Fatal(err)
	}
}

func TestCompletedReplayAfterSupersessionDoesNotAuthorizeEffect(t *testing.T) {
	ctx, s, c := context.Background(), openTest(t, privateTempDir(t)), sampleCommand()
	if _, err := s.Reserve(ctx, c); err != nil {
		t.Fatal(err)
	}
	receipt, err := s.Complete(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	next := c
	next.ID = "55555555-5555-5555-5555-555555555555"
	next.Revision++
	if _, err := s.Reserve(ctx, next); err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(ctx, c)
	if err != nil || r.Receipt == nil || r.NeedsReconcile || !reflect.DeepEqual(receipt, *r.Receipt) {
		t.Fatalf("%+v %v", r, err)
	}
	again, err := s.Complete(ctx, c)
	if err != nil || !reflect.DeepEqual(again, receipt) {
		t.Fatal("historical receipt lost", err)
	}
	if _, err := s.Complete(ctx, next); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityAndPayloadCannotChange(t *testing.T) {
	for _, field := range []string{"payload", "resource", "revision", "operation"} {
		t.Run(field, func(t *testing.T) {
			ctx, s, c := context.Background(), openTest(t, privateTempDir(t)), sampleCommand()
			if _, err := s.Reserve(ctx, c); err != nil {
				t.Fatal(err)
			}
			changed := c
			switch field {
			case "payload":
				changed.Payload = []byte(`{"other":true}`)
			case "resource":
				changed.ResourceID = c.ID
			case "revision":
				changed.Revision++
			case "operation":
				changed.Operation = "remove"
			}
			if _, err := s.Reserve(ctx, changed); !errors.Is(err, ErrConflict) {
				t.Fatalf("reserve: %v", err)
			}
			if _, err := s.Complete(ctx, changed); !errors.Is(err, ErrConflict) {
				t.Fatalf("complete: %v", err)
			}
			if _, err := s.Complete(ctx, c); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCompleteRequiresReservation(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	if _, err := s.Complete(context.Background(), sampleCommand()); !errors.Is(err, ErrNotReserved) {
		t.Fatal(err)
	}
}

func TestNodeBindingAndWrongNode(t *testing.T) {
	dir, ctx := privateTempDir(t), context.Background()
	s := openTest(t, dir)
	c := sampleCommand()
	c.NodeID = otherNode
	if _, err := s.Reserve(ctx, c); !errors.Is(err, ErrWrongNode) {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, c); !errors.Is(err, ErrWrongNode) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(ctx, dir, otherNode); !errors.Is(err, ErrNodeBinding) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("rebind: %v", err)
	}
	openTest(t, dir)
}

func TestMalformedCommandDoesNotReserve(t *testing.T) {
	cases := []struct {
		name   string
		change func(*command.Command)
	}{
		{"id", func(c *command.Command) { c.ID = "bad" }}, {"node", func(c *command.Command) { c.NodeID = "bad" }},
		{"resource", func(c *command.Command) { c.ResourceID = "bad" }}, {"revision", func(c *command.Command) { c.Revision = 0 }},
		{"operation", func(c *command.Command) { c.Operation = "exec" }}, {"json", func(c *command.Command) { c.Payload = []byte(`{"secret":`) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, c := openTest(t, privateTempDir(t)), sampleCommand()
			tc.change(&c)
			if _, err := s.Reserve(context.Background(), c); !errors.Is(err, command.ErrInvalid) {
				t.Fatal(err)
			}
			if _, err := s.Complete(context.Background(), c); !errors.Is(err, command.ErrInvalid) {
				t.Fatal(err)
			}
			var count int
			if err := s.db.QueryRow("SELECT count(*) FROM inbox").Scan(&count); err != nil || count != 0 {
				t.Fatalf("count=%d err=%v", count, err)
			}
		})
	}
}

func TestFailedTransactionRollsBackAllState(t *testing.T) {
	ctx, s, old := context.Background(), openTest(t, privateTempDir(t)), sampleCommand()
	if _, err := s.Reserve(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_highwater BEFORE UPDATE ON resource_highwater BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	next := old
	next.ID = "55555555-5555-5555-5555-555555555555"
	next.Revision++
	if _, err := s.Reserve(ctx, next); err == nil {
		t.Fatal("expected injected failure")
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_highwater"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, next); !errors.Is(err, ErrNotReserved) {
		t.Fatal("insert was not rolled back", err)
	}
	if _, err := s.Complete(ctx, old); err != nil {
		t.Fatal("old state changed", err)
	}
}

func TestNoPayloadInDatabaseOrSidecars(t *testing.T) {
	dir, c := privateTempDir(t), sampleCommand()
	s := openTest(t, dir)
	if _, err := s.Reserve(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == lockName {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("DO-NOT-PERSIST-PAYLOAD-453193")) {
			t.Fatal("payload persisted in", entry.Name())
		}
	}
}

func TestSQLiteDurabilityConfiguration(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "2", "foreign_keys": "1", "busy_timeout": "5000", "wal_autocheckpoint": "1000", "user_version": fmt.Sprint(schemaVersion)} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
			t.Fatalf("%s=%s want %s (%v)", pragma, got, want, err)
		}
	}
	if s.db.Stats().MaxOpenConnections != 1 {
		t.Fatal("unbounded pool")
	}
}

func TestUnknownSchemaIsRejected(t *testing.T) {
	dir := privateTempDir(t)
	s := openTest(t, dir)
	if _, err := s.db.Exec("PRAGMA user_version=99"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrUnknownSchema) {
		if got != nil {
			got.Close()
		}
		t.Fatal(err)
	}
}

func TestProcessOwnershipAndReopen(t *testing.T) {
	dir := privateTempDir(t)
	s := openTest(t, dir)
	before, err := os.Stat(filepath.Join(dir, lockName))
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrLocked) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("double owner: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	openTest(t, dir)
	after, err := os.Stat(filepath.Join(dir, lockName))
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("ownership lock replaced", err)
	}
}

func TestConcurrentReserveAndComplete(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), sampleCommand(), context.Background()
	const workers = 20
	var wg sync.WaitGroup
	fresh := make(chan bool, workers)
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := s.Reserve(ctx, c)
			if err != nil {
				errs <- err
				return
			}
			fresh <- !r.NeedsReconcile && r.Receipt == nil
		}()
	}
	wg.Wait()
	close(fresh)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	n := 0
	for v := range fresh {
		if v {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("new reservations=%d", n)
	}
	receipts := make(chan Receipt, workers)
	errs = make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := s.Complete(ctx, c)
			if err != nil {
				errs <- err
				return
			}
			receipts <- r
		}()
	}
	wg.Wait()
	close(receipts)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	var first *Receipt
	for r := range receipts {
		if first == nil {
			x := r
			first = &x
		} else if !reflect.DeepEqual(*first, r) {
			t.Fatal("non-idempotent receipt")
		}
	}
}

func TestCancelledAndClosedOperations(t *testing.T) {
	s, c := openTest(t, privateTempDir(t)), sampleCommand()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Reserve(ctx, c); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := s.Complete(context.Background(), c); !errors.Is(err, ErrNotReserved) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(context.Background(), c); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := s.Complete(context.Background(), c); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeInputPaths(t *testing.T) {
	for _, path := range []string{"", ".", filepath.Join(privateTempDir(t), "missing-parent", "child")} {
		if s, err := Open(context.Background(), path, testNode); err == nil {
			if s != nil {
				s.Close()
			}
			t.Fatalf("accepted %q", path)
		}
	}
	dir := privateTempDir(t)
	if s, err := Open(context.Background(), dir, "bad"); !errors.Is(err, command.ErrInvalid) {
		if s != nil {
			s.Close()
		}
		t.Fatal(err)
	}
}

func TestJournalCrashHelper(t *testing.T) {
	mode := os.Getenv("APADANA_JOURNAL_CHILD_MODE")
	if mode == "" {
		return
	}
	s, err := Open(context.Background(), os.Getenv("APADANA_JOURNAL_CHILD_DIR"), testNode)
	if mode == "locked" {
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("expected ownership rejection: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(mode, "peer-") {
		c := peerCommand(t)
		if _, err = s.ReservePeer(context.Background(), c, peerIdentity); err != nil {
			t.Fatal(err)
		}
		if mode != "peer-reserve" {
			if _, err = s.CompletePeer(context.Background(), c, peerIdentity); err != nil {
				t.Fatal(err)
			}
		}
		if mode == "peer-retire" {
			remove := peerRemove(t, c)
			if _, err = s.ReservePeer(context.Background(), remove, peerIdentity); err != nil {
				t.Fatal(err)
			}
			if _, err = s.CompletePeer(context.Background(), remove, peerIdentity); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		if _, err = s.Reserve(context.Background(), sampleCommand()); err != nil {
			t.Fatal(err)
		}
		if mode == "complete" {
			if _, err = s.Complete(context.Background(), sampleCommand()); err != nil {
				t.Fatal(err)
			}
		}
	}
	fmt.Println("JOURNAL_COMMIT_READY")
	for {
		time.Sleep(time.Hour)
	}
}

func TestSubprocessCrashRecovery(t *testing.T) {
	for _, mode := range []string{"reserve", "complete", "peer-reserve", "peer-complete", "peer-retire"} {
		t.Run(mode, func(t *testing.T) {
			dir := privateTempDir(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestJournalCrashHelper$")
			cmd.Env = append(os.Environ(), "APADANA_JOURNAL_CHILD_MODE="+mode, "APADANA_JOURNAL_CHILD_DIR="+dir)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			ready := make(chan bool, 1)
			go func() {
				scanner := bufio.NewScanner(out)
				for scanner.Scan() {
					if strings.Contains(scanner.Text(), "JOURNAL_COMMIT_READY") {
						ready <- true
						return
					}
				}
				ready <- false
			}()
			select {
			case ok := <-ready:
				if !ok {
					_ = cmd.Wait()
					t.Fatal("child did not commit:", stderr.String())
				}
			case <-time.After(20 * time.Second):
				t.Fatal("child commit timeout")
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("child was not interrupted")
			}
			s := openTest(t, dir)
			if strings.HasPrefix(mode, "peer-") {
				c := peerCommand(t)
				wantState := "reserved"
				if mode == "peer-complete" {
					wantState = "active"
				}
				if mode == "peer-retire" {
					c = peerRemove(t, c)
					wantState = "retired"
				}
				lookup, err := s.LookupPeer(context.Background(), c, peerIdentity)
				if err != nil || lookup.Binding == nil || lookup.Binding.State != wantState || lookup.Reservation == nil {
					t.Fatalf("lost peer commit %+v %v", lookup, err)
				}
				if (lookup.Reservation.Receipt == nil) != (mode == "peer-reserve") {
					t.Fatal("wrong peer receipt recovery")
				}
				return
			}
			r, err := s.Reserve(context.Background(), sampleCommand())
			if err != nil {
				t.Fatal(err)
			}
			if mode == "reserve" && (!r.NeedsReconcile || r.Receipt != nil) {
				t.Fatalf("lost pending: %+v", r)
			}
			if mode == "complete" && (r.NeedsReconcile || r.Receipt == nil) {
				t.Fatalf("lost completed: %+v", r)
			}
		})
	}
}

func TestOtherProcessCannotOwnStore(t *testing.T) {
	dir := privateTempDir(t)
	openTest(t, dir)
	cmd := exec.Command(os.Args[0], "-test.run=^TestJournalCrashHelper$")
	cmd.Env = append(os.Environ(), "APADANA_JOURNAL_CHILD_MODE=locked", "APADANA_JOURNAL_CHILD_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ownership: %v %s", err, out)
	}
}
