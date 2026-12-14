package journal

import (
	"context"
	"errors"
	"sync"
	"testing"

	"apadana.local/apadana/internal/protocols/wireguard"
)

func TestPeerCoordinatorWrongNodeAndClosedDoNotAcquire(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	for _, node := range []string{otherNode, "", "not-a-node"} {
		if release, err := s.ClaimPeerCoordinator(node); !errors.Is(err, ErrWrongNode) || release != nil {
			t.Fatalf("wrong node acquired lease: %v", err)
		}
	}
	release, err := s.ClaimPeerCoordinator(testNode)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if release, err := s.ClaimPeerCoordinator(testNode); !errors.Is(err, ErrClosed) || release != nil {
		t.Fatal(err)
	}
}

func TestPeerCoordinatorCloseRetainsDatabaseAndOSOwnership(t *testing.T) {
	dir := privateTempDir(t)
	s := openTest(t, dir)
	release, err := s.ClaimPeerCoordinator(testNode)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if duplicate, err := s.ClaimPeerCoordinator(testNode); !errors.Is(err, ErrCoordinatorOwned) || duplicate != nil {
		t.Fatal("duplicate coordinator admitted", err)
	}
	if err := s.Close(); !errors.Is(err, ErrCoordinatorOwned) {
		t.Fatal("live coordinator closed", err)
	}
	if other, err := Open(context.Background(), dir, testNode); !errors.Is(err, ErrLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatal("failed Close released OS lock", err)
	}

	c := peerCommand(t)
	requirePeerReserved(t, s, c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.CompletePeer(ctx, c, peerIdentity); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := s.Close(); !errors.Is(err, ErrCoordinatorOwned) {
		t.Fatal("cancellation released coordinator lease", err)
	}
	requirePeerComplete(t, s, c)
	release()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTest(t, dir)
	view, err := reopened.LookupPeer(context.Background(), c, peerIdentity)
	if err != nil || view.Reservation == nil || view.Reservation.Receipt == nil {
		t.Fatal("close guard damaged persisted receipt", err)
	}
}

func TestPeerCoordinatorReleaseIsIdempotentAcrossLaterLease(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	first, err := s.ClaimPeerCoordinator(testNode)
	if err != nil {
		t.Fatal(err)
	}
	first()
	second, err := s.ClaimPeerCoordinator(testNode)
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); first() }()
	}
	wg.Wait()
	if err := s.Close(); !errors.Is(err, ErrCoordinatorOwned) {
		t.Fatal("old release cleared later coordinator", err)
	}
	second()
	second()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPeerCoordinatorConcurrentClaimsHaveOneOwner(t *testing.T) {
	s := openTest(t, privateTempDir(t))
	var wg sync.WaitGroup
	wins := make(chan func(), 16)
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := s.ClaimPeerCoordinator(testNode)
			if err == nil {
				wins <- release
			} else if !errors.Is(err, ErrCoordinatorOwned) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(wins)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if len(wins) != 1 {
		t.Fatalf("coordinator winners=%d", len(wins))
	}
	for release := range wins {
		release()
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPeerSecretReferenceSchemaRejectsPartialNullPairs(t *testing.T) {
	for _, tc := range []struct {
		name        string
		id, version any
		valid       bool
	}{
		{"id-only", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", nil, false},
		{"version-only", nil, int64(1), false},
		{"zero-version", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", int64(0), false},
		{"negative-version", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", int64(-1), false},
		{"both-present", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", int64(1), true},
		{"both-null", nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTest(t, privateTempDir(t))
			d, err := wireguard.DecodePeerCommand(peerCommand(t))
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.db.Exec(`INSERT INTO peer_bindings(resource_id,generation,interface_id,interface_identity,public_key,address_ipv4,credential_revision,psk_ref_id,psk_ref_version,state) VALUES(?,?,?,?,?,?,?,?,?,'reserved')`, d.Envelope.ResourceID, d.Envelope.Generation, d.Peer.InterfaceID, peerIdentity[:], d.Peer.PublicKey[:], d.Peer.AddressIPv4.String(), d.Peer.CredentialRevision, tc.id, tc.version)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t err=%v", tc.valid, err)
			}
			var count int
			if err := s.db.QueryRow("SELECT count(*) FROM peer_bindings").Scan(&count); err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.valid {
				want = 1
			}
			if count != want {
				t.Fatalf("partial constraint write count=%d want=%d", count, want)
			}
		})
	}
}
