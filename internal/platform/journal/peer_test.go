package journal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/wireguard"
)

var peerIdentity = [32]byte{91, 12, 7}

func peerCommand(t *testing.T) command.Command {
	t.Helper()
	c := sampleCommand()
	key := [32]byte{23, 67}
	payload := map[string]any{"kind": wireguard.PeerKind, "interface_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "public_key": base64.StdEncoding.EncodeToString(key[:]), "address_ipv4": "10.33.0.2/32", "credential_revision": 1, "preshared_key_ref": map[string]any{"id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "version": 1}}
	c.Payload, _ = json.Marshal(payload)
	return c
}

func changePeer(t *testing.T, c command.Command, field string, value any) command.Command {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(c.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if value == nil {
		delete(p, field)
	} else {
		p[field] = value
	}
	c.Payload, _ = json.Marshal(p)
	return c
}

func peerRemove(t *testing.T, c command.Command) command.Command {
	t.Helper()
	c.ID = "55555555-5555-5555-5555-555555555555"
	c.Revision++
	c.Operation = "remove"
	return changePeer(t, c, "preshared_key_ref", nil)
}

func requirePeerReserved(t *testing.T, s *Store, c command.Command) {
	t.Helper()
	if _, err := s.ReservePeer(context.Background(), c, peerIdentity); err != nil {
		t.Fatal(err)
	}
}

func requirePeerComplete(t *testing.T, s *Store, c command.Command) Receipt {
	t.Helper()
	r, err := s.CompletePeer(context.Background(), c, peerIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPeerLookupIsReadOnlyAndCompleteNeedsReservation(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	r, err := s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || r.Binding != nil || r.Reservation != nil {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := s.CompletePeer(ctx, c, peerIdentity); !errors.Is(err, ErrNotReserved) {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM inbox)+(SELECT count(*) FROM peer_bindings)`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("lookup wrote rows=%d: %v", rows, err)
	}
}

func TestPeerReservedActiveReplayAndReopen(t *testing.T) {
	dir, ctx, c := privateTempDir(t), context.Background(), peerCommand(t)
	s := openTest(t, dir)
	first, err := s.ReservePeer(ctx, c, peerIdentity)
	if err != nil || first.NeedsReconcile || first.Receipt != nil {
		t.Fatalf("%+v %v", first, err)
	}
	lookup, err := s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || lookup.Binding == nil || lookup.Binding.State != "reserved" || lookup.Reservation == nil || !lookup.Reservation.NeedsReconcile {
		t.Fatalf("%+v %v", lookup, err)
	}
	lookup.Binding.PresharedKeyRef.Version = 999
	lookup.Reservation.Digest[0] ^= 0xff
	receipt := requirePeerComplete(t, s, c)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, dir)
	lookup, err = s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || lookup.Binding.State != "active" || lookup.Binding.PresharedKeyRef.Version != 1 || lookup.Reservation.Receipt == nil || !reflect.DeepEqual(receipt, *lookup.Reservation.Receipt) {
		t.Fatalf("%+v %v", lookup, err)
	}
	if again := requirePeerComplete(t, s, c); !reflect.DeepEqual(receipt, again) {
		t.Fatal("receipt changed")
	}
}

func TestPeerImmutableTargetRejectsWithoutAdvancingHighwater(t *testing.T) {
	key := [32]byte{99}
	for _, tc := range []struct {
		name, field string
		value       any
		stamp       [32]byte
	}{
		{"interface", "interface_id", "cccccccc-cccc-cccc-cccc-cccccccccccc", peerIdentity},
		{"instance", "", nil, [32]byte{81}},
		{"key", "public_key", base64.StdEncoding.EncodeToString(key[:]), peerIdentity},
		{"ip", "address_ipv4", "10.33.0.3/32", peerIdentity},
		{"credential", "credential_revision", 2, peerIdentity},
		{"secret-id", "preshared_key_ref", map[string]any{"id": "cccccccc-cccc-cccc-cccc-cccccccccccc", "version": 1}, peerIdentity},
		{"secret-version", "preshared_key_ref", map[string]any{"id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "version": 2}, peerIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
			requirePeerReserved(t, s, c)
			next := c
			next.ID = "66666666-6666-6666-6666-666666666666"
			next.Revision++
			if tc.field != "" {
				next = changePeer(t, next, tc.field, tc.value)
			}
			if _, err := s.LookupPeer(ctx, next, tc.stamp); !errors.Is(err, ErrPeerTargetConflict) {
				t.Fatal(err)
			}
			if _, err := s.ReservePeer(ctx, next, tc.stamp); !errors.Is(err, ErrPeerTargetConflict) {
				t.Fatal(err)
			}
			if _, err := s.CompletePeer(ctx, c, peerIdentity); err != nil {
				t.Fatal("valid older reservation lost", err)
			}
		})
	}
}

func TestPeerUniqueReservedAndActiveKeyAndAddress(t *testing.T) {
	for _, active := range []bool{false, true} {
		for _, collision := range []string{"key", "address"} {
			t.Run(fmt.Sprintf("active=%t/%s", active, collision), func(t *testing.T) {
				s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
				requirePeerReserved(t, s, c)
				if active {
					requirePeerComplete(t, s, c)
				}
				other := c
				other.ID = "77777777-7777-7777-7777-777777777777"
				other.ResourceID = "88888888-8888-8888-8888-888888888888"
				if collision == "key" {
					other = changePeer(t, other, "address_ipv4", "10.33.0.8/32")
				} else {
					key := [32]byte{92}
					other = changePeer(t, other, "public_key", base64.StdEncoding.EncodeToString(key[:]))
				}
				if _, err := s.ReservePeer(ctx, other, peerIdentity); !errors.Is(err, ErrPeerOwnershipConflict) {
					t.Fatal(err)
				}
				var count int
				if err := s.db.QueryRow("SELECT count(*) FROM resource_highwater WHERE resource_id=?", other.ResourceID).Scan(&count); err != nil || count != 0 {
					t.Fatalf("rejected claim advanced highwater %d %v", count, err)
				}
			})
		}
	}
}

func TestPeerNewGenerationRequiresRetirementForBothOperations(t *testing.T) {
	for _, op := range []string{"ensure", "remove"} {
		t.Run(op, func(t *testing.T) {
			s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
			requirePeerReserved(t, s, c)
			next := c
			next.ID = "66666666-6666-6666-6666-666666666666"
			next.Generation = 2
			if op == "remove" {
				next = peerRemove(t, next)
			}
			if _, err := s.ReservePeer(ctx, next, peerIdentity); !errors.Is(err, ErrPeerRetirementRequired) {
				t.Fatal(err)
			}
			requirePeerComplete(t, s, c)
		})
	}
}

func TestPeerRetireRecreateAndHistoricalReplayNeverClaimsReusedTarget(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	requirePeerReserved(t, s, c)
	original := requirePeerComplete(t, s, c)
	remove := peerRemove(t, c)
	requirePeerReserved(t, s, remove)
	deleted := requirePeerComplete(t, s, remove)
	stale := c
	stale.ID = "66666666-6666-6666-6666-666666666666"
	stale.Revision = 3
	if _, err := s.ReservePeer(ctx, stale, peerIdentity); !errors.Is(err, ErrPeerRetired) {
		t.Fatal(err)
	}
	other := c
	other.ID = "77777777-7777-7777-7777-777777777777"
	other.ResourceID = "88888888-8888-8888-8888-888888888888"
	requirePeerReserved(t, s, other)
	requirePeerComplete(t, s, other)
	for _, old := range []struct {
		c command.Command
		r Receipt
	}{{c, original}, {remove, deleted}} {
		lookup, err := s.LookupPeer(ctx, old.c, [32]byte{77})
		if err != nil || lookup.Reservation.Receipt == nil || !reflect.DeepEqual(old.r, *lookup.Reservation.Receipt) || lookup.Binding.State != "retired" {
			t.Fatalf("historical replay %+v %v", lookup, err)
		}
		if _, err := s.ReservePeer(ctx, old.c, peerIdentity); err != nil {
			t.Fatal(err)
		}
		if receipt := requirePeerComplete(t, s, old.c); !reflect.DeepEqual(old.r, receipt) {
			t.Fatal("historical receipt changed")
		}
	}
	key := [32]byte{43}
	next := c
	next.ID = "99999999-9999-9999-9999-999999999999"
	next.Generation = 2
	next = changePeer(t, next, "public_key", base64.StdEncoding.EncodeToString(key[:]))
	next = changePeer(t, next, "address_ipv4", "10.33.0.9/32")
	requirePeerReserved(t, s, next)
	requirePeerComplete(t, s, next)
	look, err := s.LookupPeer(ctx, other, peerIdentity)
	if err != nil || look.Binding.State != "active" {
		t.Fatal("old replay changed new owner", err)
	}
}

func TestPeerUnboundRemoveKeepsTombstoneWithoutSecret(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerRemove(t, peerCommand(t)), context.Background()
	requirePeerReserved(t, s, c)
	requirePeerComplete(t, s, c)
	lookup, err := s.LookupPeer(ctx, c, peerIdentity)
	if err != nil || lookup.Binding.State != "retired" || lookup.Binding.PresharedKeyRef != nil {
		t.Fatalf("%+v %v", lookup, err)
	}
}

func TestPeerRemovalPreservesSecretReference(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	requirePeerReserved(t, s, c)
	requirePeerComplete(t, s, c)
	remove := peerRemove(t, c)
	requirePeerReserved(t, s, remove)
	requirePeerComplete(t, s, remove)
	lookup, err := s.LookupPeer(ctx, remove, peerIdentity)
	if err != nil || lookup.Binding.PresharedKeyRef == nil || lookup.Binding.PresharedKeyRef.Version != 1 {
		t.Fatalf("lost metadata: %+v %v", lookup, err)
	}
}

func TestPeerReserveFailureRollsBackBindingAndHighwater(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
			if existing {
				requirePeerReserved(t, s, c)
			}
			if _, err := s.db.Exec(`CREATE TRIGGER reject_peer_map BEFORE INSERT ON peer_command_bindings BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
				t.Fatal(err)
			}
			next := c
			if existing {
				next.ID = "66666666-6666-6666-6666-666666666666"
				next.Revision++
			}
			if _, err := s.ReservePeer(ctx, next, peerIdentity); err == nil {
				t.Fatal("missing injected failure")
			}
			var count int
			if err := s.db.QueryRow(`SELECT count(*) FROM inbox WHERE command_id=?`, next.ID).Scan(&count); err != nil || count != 0 {
				t.Fatalf("partial inbox %d %v", count, err)
			}
			if existing {
				requirePeerComplete(t, s, c)
			} else {
				if err := s.db.QueryRow(`SELECT count(*) FROM peer_bindings`).Scan(&count); err != nil || count != 0 {
					t.Fatalf("partial binding %d %v", count, err)
				}
			}
		})
	}
}

func TestPeerCompletionFailureDoesNotRetireOrReleaseOwnership(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	requirePeerReserved(t, s, c)
	requirePeerComplete(t, s, c)
	remove := peerRemove(t, c)
	requirePeerReserved(t, s, remove)
	if _, err := s.db.Exec(`CREATE TRIGGER reject_peer_complete BEFORE UPDATE ON inbox WHEN NEW.state='completed' BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if receipt, err := s.CompletePeer(ctx, remove, peerIdentity); err == nil || receipt.CommandID != "" {
		t.Fatal("false receipt", err)
	}
	look, err := s.LookupPeer(ctx, remove, peerIdentity)
	if err != nil || look.Binding.State != "active" || look.Reservation.Receipt != nil || !look.Reservation.NeedsReconcile {
		t.Fatalf("partial completion %+v %v", look, err)
	}
	other := c
	other.ID = "77777777-7777-7777-7777-777777777777"
	other.ResourceID = "88888888-8888-8888-8888-888888888888"
	if _, err := s.ReservePeer(ctx, other, peerIdentity); !errors.Is(err, ErrPeerOwnershipConflict) {
		t.Fatal("slot released too early", err)
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_peer_complete"); err != nil {
		t.Fatal(err)
	}
	requirePeerComplete(t, s, remove)
	requirePeerReserved(t, s, other)
}

func TestPeerDeferredCommitFailureRollsBackAndConnectionRecovers(t *testing.T) {
	for _, phase := range []string{"reserve", "complete"} {
		t.Run(phase, func(t *testing.T) {
			s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
			if _, err := s.db.Exec(`CREATE TABLE deferred_parent(id INTEGER PRIMARY KEY);
CREATE TABLE deferred_child(parent_id INTEGER REFERENCES deferred_parent(id) DEFERRABLE INITIALLY DEFERRED)`); err != nil {
				t.Fatal(err)
			}
			if phase == "reserve" {
				if _, err := s.db.Exec(`CREATE TRIGGER fail_commit AFTER INSERT ON peer_command_bindings BEGIN INSERT INTO deferred_child(parent_id) VALUES(1); END`); err != nil {
					t.Fatal(err)
				}
				if reservation, err := s.ReservePeer(ctx, c, peerIdentity); err == nil || reservation.CommandID != "" {
					t.Fatal("false reservation", err)
				}
				lookup, err := s.LookupPeer(ctx, c, peerIdentity)
				if err != nil || lookup.Binding != nil || lookup.Reservation != nil {
					t.Fatalf("partial reserve after failed COMMIT: %+v %v", lookup, err)
				}
			} else {
				requirePeerReserved(t, s, c)
				requirePeerComplete(t, s, c)
				c = peerRemove(t, c)
				requirePeerReserved(t, s, c)
				if _, err := s.db.Exec(`CREATE TRIGGER fail_commit AFTER UPDATE ON inbox WHEN NEW.state='completed' BEGIN INSERT INTO deferred_child(parent_id) VALUES(1); END`); err != nil {
					t.Fatal(err)
				}
				if receipt, err := s.CompletePeer(ctx, c, peerIdentity); err == nil || receipt.CommandID != "" {
					t.Fatal("false receipt", err)
				}
				lookup, err := s.LookupPeer(ctx, c, peerIdentity)
				if err != nil || lookup.Binding.State != "active" || lookup.Reservation.Receipt != nil {
					t.Fatalf("partial retire after failed COMMIT: %+v %v", lookup, err)
				}
			}
			if _, err := s.db.Exec("DROP TRIGGER fail_commit"); err != nil {
				t.Fatal("connection not recovered", err)
			}
			requirePeerReserved(t, s, c)
			requirePeerComplete(t, s, c)
		})
	}
}

func TestPeerConcurrentKeyClaimsHaveOneWinner(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	var wg sync.WaitGroup
	wins := make(chan command.Command, 12)
	errs := make(chan error, 12)
	for i := 1; i <= 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			candidate := c
			candidate.ID = fmt.Sprintf("%08x-3333-3333-3333-333333333333", i)
			candidate.ResourceID = fmt.Sprintf("%08x-4444-4444-4444-444444444444", i)
			if _, err := s.ReservePeer(ctx, candidate, peerIdentity); err == nil {
				wins <- candidate
			} else if !errors.Is(err, ErrPeerOwnershipConflict) {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(wins)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if len(wins) != 1 {
		t.Fatalf("winners %d", len(wins))
	}
	for winner := range wins {
		requirePeerComplete(t, s, winner)
	}
}

func TestPeerAPIsRejectGenericBypass(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	if _, err := s.Reserve(ctx, c); !errors.Is(err, ErrPeerAPIRequired) {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, c); !errors.Is(err, ErrPeerAPIRequired) {
		t.Fatal(err)
	}
	requirePeerReserved(t, s, c)
	generic := sampleCommand()
	generic.ID = "66666666-6666-6666-6666-666666666666"
	generic.Revision++
	if _, err := s.Reserve(ctx, generic); !errors.Is(err, ErrPeerAPIRequired) {
		t.Fatal(err)
	}
	if _, err := s.Complete(ctx, generic); !errors.Is(err, ErrPeerAPIRequired) {
		t.Fatal(err)
	}
	requirePeerComplete(t, s, c)
}

func TestPeerSupersededPendingAndStaleVersionsCannotComplete(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	requirePeerReserved(t, s, c)
	remove := peerRemove(t, c)
	requirePeerReserved(t, s, remove)
	if _, err := s.LookupPeer(ctx, c, peerIdentity); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if _, err := s.CompletePeer(ctx, c, peerIdentity); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if _, err := s.ReservePeer(ctx, c, peerIdentity); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	requirePeerComplete(t, s, remove)
	older := c
	older.ID = "66666666-6666-6666-6666-666666666666"
	if _, err := s.ReservePeer(ctx, older, peerIdentity); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
}

func TestPeerCommandCannotChangeDigestAndRetiredGenerationStaysTerminal(t *testing.T) {
	s, c, ctx := openTest(t, privateTempDir(t)), peerCommand(t), context.Background()
	requirePeerReserved(t, s, c)
	changed := changePeer(t, c, "credential_revision", 2)
	if _, err := s.LookupPeer(ctx, changed, peerIdentity); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := s.ReservePeer(ctx, changed, peerIdentity); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := s.CompletePeer(ctx, changed, peerIdentity); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	requirePeerComplete(t, s, c)
	remove := peerRemove(t, c)
	requirePeerReserved(t, s, remove)
	requirePeerComplete(t, s, remove)
	newRemove := remove
	newRemove.ID = "66666666-6666-6666-6666-666666666666"
	newRemove.Revision++
	if _, err := s.ReservePeer(ctx, newRemove, peerIdentity); !errors.Is(err, ErrPeerRetired) {
		t.Fatal(err)
	}
}

func TestPeerCancellationClosedWrongNodeAndInvalidInput(t *testing.T) {
	for _, method := range []string{"lookup", "reserve", "complete"} {
		t.Run(method, func(t *testing.T) {
			s, c := openTest(t, privateTempDir(t)), peerCommand(t)
			call := func(ctx context.Context, c command.Command, identity [32]byte) error {
				switch method {
				case "lookup":
					_, err := s.LookupPeer(ctx, c, identity)
					return err
				case "reserve":
					_, err := s.ReservePeer(ctx, c, identity)
					return err
				default:
					_, err := s.CompletePeer(ctx, c, identity)
					return err
				}
			}
			wrong := c
			wrong.NodeID = otherNode
			if err := call(context.Background(), wrong, peerIdentity); !errors.Is(err, ErrWrongNode) {
				t.Fatal(err)
			}
			if err := call(context.Background(), c, [32]byte{}); !errors.Is(err, ErrPeerTargetConflict) {
				t.Fatal(err)
			}
			bad := changePeer(t, c, "extra", true)
			if err := call(context.Background(), bad, peerIdentity); !errors.Is(err, wireguard.ErrInvalid) {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := call(ctx, c, peerIdentity); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if err := call(context.Background(), c, peerIdentity); !errors.Is(err, ErrClosed) {
				t.Fatal(err)
			}
		})
	}
}
