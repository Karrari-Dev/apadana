package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"apadana.local/apadana/db/migrations"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const wgInterfaceID = "cccccccc-1111-4111-8111-111111111111"

func wgInterface() WGInterface {
	return WGInterface{ID: wgInterfaceID, NodeID: testNode, Pool: netip.MustParsePrefix("10.77.0.0/29"), ServerAddress: netip.MustParseAddr("10.77.0.1"), PublicKey: [32]byte{17, 4}, Endpoint: "vpn.example.test:51820", DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
}

func wgProvision(t *testing.T, n int) WGProvision {
	t.Helper()
	p := WGProvision{CommandID: fmt.Sprintf("aaaaaaaa-4444-4444-8444-%012d", n), NodeID: testNode, ResourceID: fmt.Sprintf("bbbbbbbb-4444-4444-8444-%012d", n), InterfaceID: wgInterfaceID, Generation: 1, Revision: 1, CredentialRevision: 1, PublicKey: [32]byte{byte(n), byte(n >> 8), 61}}
	p.PSKBinding = secretbox.Binding{SecretID: fmt.Sprintf("eeeeeeee-4444-4444-8444-%012d", n), Version: 1, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: 1, CredentialRevision: 1, Kind: secretbox.KindWireGuardPSK}
	p.PrivateBinding = p.PSKBinding
	p.PrivateBinding.SecretID = fmt.Sprintf("ffffffff-4444-4444-8444-%012d", n)
	p.PrivateBinding.Kind = secretbox.KindWireGuardPrivateKey
	_, p.PSKEnvelope = encryptedFixture(t, p.PSKBinding)
	_, p.PrivateEnvelope = encryptedFixture(t, p.PrivateBinding)
	return p
}

func TestWGValidationBeforeDatabase(t *testing.T) {
	if s, err := NewWireGuardStore(nil); s != nil || !errors.Is(err, ErrWGInvalid) {
		t.Fatal("nil pool accepted", err)
	}
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	tx := forbiddenSecretTx{}
	for _, tc := range []struct {
		name string
		edit func(*WGInterface)
	}{
		{"node", func(v *WGInterface) { v.NodeID = "" }},
		{"id", func(v *WGInterface) { v.ID = "00000000-0000-0000-0000-000000000000" }},
		{"pool-v6", func(v *WGInterface) { v.Pool = netip.MustParsePrefix("2001:db8::/64") }},
		{"pool-too-large", func(v *WGInterface) { v.Pool = netip.MustParsePrefix("10.0.0.0/15") }},
		{"pool-too-small", func(v *WGInterface) { v.Pool = netip.MustParsePrefix("10.0.0.0/31") }},
		{"pool-hostbits", func(v *WGInterface) { v.Pool = netip.MustParsePrefix("10.77.0.1/29") }},
		{"server-outside", func(v *WGInterface) { v.ServerAddress = netip.MustParseAddr("10.78.0.1") }},
		{"server-network", func(v *WGInterface) { v.ServerAddress = v.Pool.Addr() }},
		{"server-broadcast", func(v *WGInterface) { v.ServerAddress = netip.MustParseAddr("10.77.0.7") }},
		{"server-loopback", func(v *WGInterface) {
			v.Pool = netip.MustParsePrefix("127.0.0.0/24")
			v.ServerAddress = netip.MustParseAddr("127.0.0.1")
		}},
		{"key-zero", func(v *WGInterface) { v.PublicKey = [32]byte{} }},
		{"endpoint-injection", func(v *WGInterface) { v.Endpoint = "vpn.test:1\nPostUp=bad" }},
		{"dns-duplicate", func(v *WGInterface) { v.DNS = append(v.DNS, v.DNS[0]) }},
	} {
		t.Run("interface-"+tc.name, func(t *testing.T) {
			v := wgInterface()
			tc.edit(&v)
			if err := s.RegisterInterfaceTx(context.Background(), tx, v); !errors.Is(err, ErrWGInvalid) {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*WGProvision)
	}{
		{"command", func(v *WGProvision) { v.CommandID = "" }},
		{"node", func(v *WGProvision) { v.NodeID = otherNode }},
		{"resource", func(v *WGProvision) { v.ResourceID = strings.ToUpper(v.ResourceID) }},
		{"interface", func(v *WGProvision) { v.InterfaceID = "" }},
		{"generation", func(v *WGProvision) { v.Generation = 2 }},
		{"revision", func(v *WGProvision) { v.Revision = 2 }},
		{"credential", func(v *WGProvision) { v.CredentialRevision = 2 }},
		{"key", func(v *WGProvision) { v.PublicKey = [32]byte{} }},
		{"same-secret", func(v *WGProvision) { v.PrivateBinding.SecretID = v.PSKBinding.SecretID }},
		{"binding-node", func(v *WGProvision) { v.PSKBinding.NodeID = otherNode }},
		{"binding-generation", func(v *WGProvision) { v.PrivateBinding.Generation = 2 }},
		{"binding-kind", func(v *WGProvision) { v.PSKBinding.Kind = secretbox.KindWireGuardPrivateKey }},
		{"envelope", func(v *WGProvision) { v.PrivateEnvelope.Format = 2 }},
	} {
		t.Run("provision-"+tc.name, func(t *testing.T) {
			v := wgProvision(t, 1)
			tc.edit(&v)
			if _, err := s.ProvisionTx(context.Background(), tx, v); !errors.Is(err, ErrWGInvalid) {
				t.Fatal(err)
			}
		})
	}
	t.Run("nil-context", func(t *testing.T) {
		if _, err := s.ProvisionTx(nil, tx, wgProvision(t, 1)); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("nil-tx", func(t *testing.T) {
		if err := s.RegisterInterfaceTx(context.Background(), nil, wgInterface()); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("remove-input", func(t *testing.T) {
		if _, err := s.RemoveVersionTx(context.Background(), tx, testNode, command(1).ResourceID, command(2).ID, 1, 0); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("complete-input", func(t *testing.T) {
		if _, err := s.CompleteTx(context.Background(), tx, Delivery{}); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("get-input", func(t *testing.T) {
		if _, err := s.Get(context.Background(), "", ""); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("interface-get-input", func(t *testing.T) {
		if _, err := s.GetInterface(context.Background(), "", wgInterfaceID); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := s.ProvisionTx(ctx, tx, wgProvision(t, 1)); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
	t.Run("nil-store", func(t *testing.T) {
		var absent *WireGuardStore
		if _, err := absent.Get(context.Background(), testNode, command(1).ResourceID); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
}

func wgDatabase(t *testing.T) (*WireGuardStore, *pgxpool.Pool, context.Context) {
	t.Helper()
	pool, ctx := database(t)
	s, err := NewWireGuardStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, wgInterface()) }); err != nil {
		t.Fatal(err)
	}
	return s, pool, ctx
}

func wgPut(t *testing.T, s *WireGuardStore, pool *pgxpool.Pool, ctx context.Context, p WGProvision) WGPlacement {
	t.Helper()
	var v WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { var err error; v, err = s.ProvisionTx(ctx, tx, p); return err })
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wgRemove(t *testing.T, s *WireGuardStore, pool *pgxpool.Pool, ctx context.Context, p WGPlacement, id string) WGPlacement {
	t.Helper()
	var v WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		v, err = s.RemoveVersionTx(ctx, tx, p.NodeID, p.ResourceID, id, 1, p.Revision)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wgComplete(t *testing.T, s *WireGuardStore, pool *pgxpool.Pool, ctx context.Context, d Delivery) WGPlacement {
	t.Helper()
	var v WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { var err error; v, err = s.CompleteTx(ctx, tx, d); return err })
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wgClaimOne(t *testing.T, pool *pgxpool.Pool, ctx context.Context, node string) Delivery {
	t.Helper()
	items, err := NewQueue(pool).Claim(ctx, node, 1, time.Minute)
	if err != nil || len(items) != 1 {
		t.Fatal("claim did not yield one command", len(items), err)
	}
	return items[0]
}

func wgCounts(t *testing.T, pool *pgxpool.Pool, ctx context.Context, placements, secrets, commands int) {
	t.Helper()
	for _, v := range []struct {
		table string
		want  int
	}{{"wireguard_placements", placements}, {"protocol_secrets", secrets}, {"sync_commands", commands}} {
		var got int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+v.table).Scan(&got); err != nil || got != v.want {
			t.Fatalf("%s rows=%d want=%d err=%v", v.table, got, v.want, err)
		}
	}
}

func TestWGInterfaceImmutableReplayAndNodeIsolation(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	v := wgInterface()
	var before, after string
	if err := pool.QueryRow(ctx, "SELECT xmin::text FROM wireguard_interfaces").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, v) }); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT xmin::text FROM wireguard_interfaces").Scan(&after); err != nil || before != after {
		t.Fatal("exact register updated row", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*WGInterface)
	}{
		{"endpoint", func(v *WGInterface) { v.Endpoint = "vpn2.example.test:443" }},
		{"server-key", func(v *WGInterface) { v.PublicKey[4] = 7 }},
		{"server-address", func(v *WGInterface) { v.ServerAddress = netip.MustParseAddr("10.77.0.2") }},
		{"pool", func(v *WGInterface) { v.Pool = netip.MustParsePrefix("10.77.0.0/28") }},
		{"dns", func(v *WGInterface) { v.DNS = []netip.Addr{netip.MustParseAddr("8.8.8.8")} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := v
			tc.edit(&changed)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, changed) })
			if !errors.Is(err, ErrWGConflict) {
				t.Fatal(err)
			}
		})
	}
	if got, err := s.GetInterface(ctx, testNode, v.ID); err != nil || !sameWGInterface(got, v) {
		t.Fatal("registered interface changed", err)
	}
	if _, err := s.GetInterface(ctx, otherNode, v.ID); !errors.Is(err, ErrWGNotFound) {
		t.Fatal("cross-node interface visible", err)
	}
	other := v
	other.NodeID = otherNode
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, other) }); err != nil {
		t.Fatal("independent node config rejected", err)
	}
}

func TestWGProvisionAtomicVisibilityReplayAndTypedCommand(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	v, err := s.ProvisionTx(ctx, tx, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Get(ctx, p.NodeID, p.ResourceID); !errors.Is(err, ErrWGNotFound) {
		t.Fatal("uncommitted placement visible", err)
	}
	wgCounts(t, pool, ctx, 0, 0, 0)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wgCounts(t, pool, ctx, 1, 2, 1)
	if v.State != "pending" || v.AddressIPv4.String() != "10.77.0.2/32" {
		t.Fatal("wrong first allocation")
	}
	decoded, err := wireguard.DecodePeerCommand(v.Command)
	if err != nil || decoded.Peer.PresharedKeyRef == nil || *decoded.Peer.PresharedKeyRef != v.PSKRef || decoded.Peer.PublicKey != p.PublicKey {
		t.Fatal("typed ensure malformed", err)
	}
	if bytes.Contains(v.Command.Payload, []byte(p.PrivateBinding.SecretID)) || bytes.Contains(v.Command.Payload, []byte("ciphertext")) {
		t.Fatal("private material/reference leaked into command")
	}
	var before, after string
	if err = pool.QueryRow(ctx, "SELECT xmin::text FROM wireguard_placements").Scan(&before); err != nil {
		t.Fatal(err)
	}
	replay := wgPut(t, s, pool, ctx, p)
	if err = pool.QueryRow(ctx, "SELECT xmin::text FROM wireguard_placements").Scan(&after); err != nil || before != after || replay.AddressIPv4 != v.AddressIPv4 {
		t.Fatal("retry mutated placement", err)
	}
	wgCounts(t, pool, ctx, 1, 2, 1)
	if _, err = s.Get(ctx, otherNode, p.ResourceID); !errors.Is(err, ErrWGNotFound) {
		t.Fatal("cross-node placement visible", err)
	}
}

func TestWGProvisionImmutableConflictsLeaveNoExtraRows(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	wgPut(t, s, pool, ctx, p)
	other := wgInterface()
	other.ID = "cccccccc-2222-4222-8222-222222222222"
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, other) }); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*WGProvision)
	}{
		{"command-id", func(v *WGProvision) { v.CommandID = command(9).ID }},
		{"key", func(v *WGProvision) { v.PublicKey[6] = 31 }},
		{"interface", func(v *WGProvision) { v.InterfaceID = other.ID }},
		{"psk-reference", func(v *WGProvision) { v.PSKBinding.SecretID = command(9).ID }},
		{"private-reference", func(v *WGProvision) { v.PrivateBinding.SecretID = command(9).ID }},
		{"psk-version", func(v *WGProvision) { v.PSKBinding.Version++ }},
		{"private-version", func(v *WGProvision) { v.PrivateBinding.Version++ }},
		{"psk-ciphertext", func(v *WGProvision) { v.PSKEnvelope.Ciphertext[4] ^= 1 }},
		{"private-ciphertext", func(v *WGProvision) { v.PrivateEnvelope.Ciphertext[4] ^= 1 }},
		{"psk-nonce", func(v *WGProvision) { v.PSKEnvelope.Nonce[4] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := p
			tc.edit(&changed)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, changed); return err })
			if !errors.Is(err, ErrWGConflict) {
				t.Fatal(err)
			}
			wgCounts(t, pool, ctx, 1, 2, 1)
		})
	}
}

func TestWGAllocationHolesExhaustionAndRemoveRetainsSlot(t *testing.T) {
	s, pool, ctx := wgDatabase(t)

	other := wgInterface()
	other.ID = "cccccccc-3333-4333-8333-333333333333"
	other.ServerAddress = netip.MustParseAddr("10.77.0.3")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, other) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"10.77.0.1/32", "10.77.0.2/32", "10.77.0.4/32", "10.77.0.5/32", "10.77.0.6/32"}
	var peers []WGPlacement
	for n, address := range want {
		p := wgProvision(t, n+1)
		p.InterfaceID = other.ID
		v := wgPut(t, s, pool, ctx, p)
		if v.AddressIPv4.String() != address {
			t.Fatalf("allocation=%s want=%s", v.AddressIPv4, address)
		}
		peers = append(peers, v)
	}
	full := wgProvision(t, 8)
	full.InterfaceID = other.ID
	checkFull := func() {
		t.Helper()
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, full); return err })
		if !errors.Is(err, ErrWGExhausted) {
			t.Fatal("pool not exhausted", err)
		}
	}
	checkFull()
	removed := wgRemove(t, s, pool, ctx, peers[1], command(21).ID)
	if removed.State != "removing" {
		t.Fatal("remove skipped pending state")
	}
	checkFull()
	d := wgClaimOne(t, pool, ctx, testNode)
	if d.Operation != "remove" {
		t.Fatal("remove priority lost")
	}
	retired := wgComplete(t, s, pool, ctx, d)
	if retired.State != "retired" {
		t.Fatal("remove receipt did not retire")
	}
	next := wgPut(t, s, pool, ctx, full)
	if next.AddressIPv4 != peers[1].AddressIPv4 {
		t.Fatal("retired hole not reused")
	}
	wgCounts(t, pool, ctx, 6, 12, 7)
}

func TestWGConcurrentAllocationsAndExactRetry(t *testing.T) {
	for _, exact := range []bool{false, true} {
		name := "independent"
		if exact {
			name = "exact-retry"
		}
		t.Run(name, func(t *testing.T) {
			s, pool, ctx := wgDatabase(t)
			iface := wgInterface()
			iface.ID = "cccccccc-5555-4555-8555-555555555555"
			iface.Pool = netip.MustParsePrefix("10.77.0.0/24")
			if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
				t.Fatal(err)
			}
			requests := make([]WGProvision, 8)
			for i := range requests {
				n := i + 1
				if exact {
					n = 1
				}
				requests[i] = wgProvision(t, n)
				requests[i].InterfaceID = iface.ID
			}

			if exact {
				for i := range requests {
					requests[i] = requests[0]
				}
			}
			var wg sync.WaitGroup
			errs := make(chan error, 8)
			for _, p := range requests {
				wg.Add(1)
				go func(p WGProvision) {
					defer wg.Done()
					errs <- pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, p); return err })
				}(p)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
			count := 8
			if exact {
				count = 1
			}
			wgCounts(t, pool, ctx, count, 2*count, count)
			var distinct int
			if err := pool.QueryRow(ctx, "SELECT count(DISTINCT address_ipv4) FROM wireguard_placements").Scan(&distinct); err != nil || distinct != count {
				t.Fatal("duplicate address allocated", err)
			}
		})
	}
}

func TestWGPublicKeyUniquenessAcrossInterfaces(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	wgPut(t, s, pool, ctx, p)
	iface := wgInterface()
	iface.ID = "cccccccc-6666-4666-8666-666666666666"
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal(err)
	}
	duplicate := wgProvision(t, 2)
	duplicate.InterfaceID = iface.ID
	duplicate.PublicKey = p.PublicKey
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, duplicate); return err })
	if !errors.Is(err, ErrWGConflict) {
		t.Fatal(err)
	}
	wgCounts(t, pool, ctx, 1, 2, 1)
	serverKey := wgProvision(t, 3)
	serverKey.PublicKey = iface.PublicKey
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, serverKey); return err })
	if !errors.Is(err, ErrWGConflict) {
		t.Fatal("server key adopted as client", err)
	}
	wgCounts(t, pool, ctx, 1, 2, 1)
}

func TestWGConcurrentConflictsHaveOneWinnerAndNoOrphans(t *testing.T) {
	for _, kind := range []string{"same-key", "same-resource", "same-command"} {
		t.Run(kind, func(t *testing.T) {
			s, pool, ctx := wgDatabase(t)
			iface := wgInterface()
			iface.ID = "cccccccc-7777-4777-8777-777777777777"
			if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
				t.Fatal(err)
			}
			a, b := wgProvision(t, 1), wgProvision(t, 2)
			b.InterfaceID = iface.ID
			switch kind {
			case "same-key":
				b.PublicKey = a.PublicKey
			case "same-resource":
				b.ResourceID = a.ResourceID
				b.PSKBinding.ResourceID = a.ResourceID
				b.PrivateBinding.ResourceID = a.ResourceID
			case "same-command":
				b.CommandID = a.CommandID
			}
			start := make(chan struct{})
			errs := make(chan error, 2)
			for _, p := range []WGProvision{a, b} {
				go func(p WGProvision) {
					<-start
					errs <- pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, p); return err })
				}(p)
			}
			close(start)
			wins, conflicts := 0, 0
			for range 2 {
				err := <-errs
				if err == nil {
					wins++
				} else if errors.Is(err, ErrWGConflict) {
					conflicts++
				} else {
					t.Fatal("unexpected conflict outcome", err)
				}
			}
			if wins != 1 || conflicts != 1 {
				t.Fatal("not exactly one winner", wins, conflicts)
			}
			wgCounts(t, pool, ctx, 1, 2, 1)
		})
	}
}

func TestWGRemoveCASReplayAndHistoricalACKNeverResurrect(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	pending := wgPut(t, s, pool, ctx, p)
	ensureDelivery := wgClaimOne(t, pool, ctx, testNode)
	active := wgComplete(t, s, pool, ctx, ensureDelivery)
	if active.State != "active" {
		t.Fatal("ensure not active")
	}
	removeID := command(31).ID
	removing := wgRemove(t, s, pool, ctx, active, removeID)
	if removing.Revision != 2 || removing.State != "removing" || removing.AddressIPv4 != pending.AddressIPv4 || removing.PublicKey != pending.PublicKey || removing.PSKRef != pending.PSKRef || removing.PrivateRef != pending.PrivateRef {
		t.Fatal("remove changed immutable identity")
	}
	decoded, err := wireguard.DecodePeerCommand(removing.Command)
	if err != nil || decoded.Peer.PresharedKeyRef != nil {
		t.Fatal("remove exposed PSK ref", err)
	}
	for _, tc := range []struct {
		name, id string
		revision int64
	}{{"stale", command(32).ID, 1}, {"wrong-retry-revision", removeID, 2}, {"different-command", command(33).ID, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				_, err := s.RemoveVersionTx(ctx, tx, testNode, p.ResourceID, tc.id, 1, tc.revision)
				return err
			})
			if !errors.Is(err, ErrWGConflict) {
				t.Fatal(err)
			}
		})
	}

	oldACK := wgComplete(t, s, pool, ctx, ensureDelivery)
	if oldACK.State != "removing" || oldACK.Command.ID != removeID {
		t.Fatal("historical ACK resurrected ensure")
	}
	oldProvision := wgPut(t, s, pool, ctx, p)
	if oldProvision.State != "removing" || oldProvision.Command.ID != removeID {
		t.Fatal("provision replay resurrected ensure")
	}
	retry := wgRemove(t, s, pool, ctx, active, removeID)
	if retry.State != "removing" || retry.Command.ID != removeID {
		t.Fatal("remove retry changed current command")
	}
	d := wgClaimOne(t, pool, ctx, testNode)
	retired := wgComplete(t, s, pool, ctx, d)
	if retired.State != "retired" {
		t.Fatal("remove not retired")
	}
	for _, replay := range []Delivery{ensureDelivery, d} {
		v := wgComplete(t, s, pool, ctx, replay)
		if v.State != "retired" || v.Command.ID != removeID {
			t.Fatal("ACK replay changed tombstone")
		}
	}
	if v := wgPut(t, s, pool, ctx, p); v.State != "retired" {
		t.Fatal("old provision revived retired placement")
	}
	if v := wgRemove(t, s, pool, ctx, active, removeID); v.State != "retired" {
		t.Fatal("remove retry revived retired placement")
	}
	replacement := wgProvision(t, 2)
	replacement.ResourceID = p.ResourceID
	replacement.PSKBinding.ResourceID = p.ResourceID
	replacement.PrivateBinding.ResourceID = p.ResourceID
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, replacement); return err })
	if !errors.Is(err, ErrWGConflict) {
		t.Fatal("retired resource adopted", err)
	}
	wgCounts(t, pool, ctx, 1, 2, 2)
}

func TestWGCompleteACKAndStateRollbackTogether(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	wgPut(t, s, pool, ctx, p)
	d := wgClaimOne(t, pool, ctx, testNode)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if v, err := s.CompleteTx(ctx, tx, d); err != nil || v.State != "active" {
		t.Fatal("complete inside transaction", err)
	}
	before, err := s.Get(ctx, testNode, p.ResourceID)
	if err != nil || before.State != "pending" {
		t.Fatal("uncommitted receipt visible", err)
	}
	var commandState string
	if err = pool.QueryRow(ctx, "SELECT state FROM sync_commands WHERE id=$1", d.ID).Scan(&commandState); err != nil || commandState != "leased" {
		t.Fatal("uncommitted ACK visible", err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := s.Get(ctx, testNode, p.ResourceID)
	if err != nil || after.State != "pending" {
		t.Fatal("rollback lost pending state", err)
	}
	if err = pool.QueryRow(ctx, "SELECT state FROM sync_commands WHERE id=$1", d.ID).Scan(&commandState); err != nil || commandState != "leased" {
		t.Fatal("ACK survived rollback", err)
	}
	completed := wgComplete(t, s, pool, ctx, d)
	if completed.State != "active" {
		t.Fatal("valid completion failed")
	}
	var beforeXmin, afterXmin string
	if err = pool.QueryRow(ctx, "SELECT xmin::text FROM wireguard_placements").Scan(&beforeXmin); err != nil {
		t.Fatal(err)
	}
	wgComplete(t, s, pool, ctx, d)
	if err = pool.QueryRow(ctx, "SELECT xmin::text FROM wireguard_placements").Scan(&afterXmin); err != nil || beforeXmin != afterXmin {
		t.Fatal("duplicate completion updated placement", err)
	}
}

func TestWGCompleteRejectsForgedExpiredAndSupersededDelivery(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	pending := wgPut(t, s, pool, ctx, p)
	d := wgClaimOne(t, pool, ctx, testNode)
	for _, tc := range []struct {
		name string
		edit func(*Delivery)
	}{
		{"digest", func(v *Delivery) { v.Digest = bytes.Repeat([]byte{1}, 32) }},
		{"lease", func(v *Delivery) { v.LeaseToken = command(99).ID }},
		{"public-key", func(v *Delivery) {
			changed := pending
			changed.PublicKey[9] = 42
			v.Command, _ = wgCommand(changed, d.ID, "ensure")
			_, v.Digest, _ = normalize(v.Command)
		}},
		{"address", func(v *Delivery) {
			changed := pending
			changed.AddressIPv4 = netip.MustParsePrefix("10.77.0.6/32")
			v.Command, _ = wgCommand(changed, d.ID, "ensure")
			_, v.Digest, _ = normalize(v.Command)
		}},
		{"interface", func(v *Delivery) {
			changed := pending
			changed.InterfaceID = command(99).ID
			v.Command, _ = wgCommand(changed, d.ID, "ensure")
			_, v.Digest, _ = normalize(v.Command)
		}},
		{"revision", func(v *Delivery) { v.Revision++; _, v.Digest, _ = normalize(v.Command) }},
		{"node", func(v *Delivery) { v.NodeID = otherNode; _, v.Digest, _ = normalize(v.Command) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := d
			tc.edit(&changed)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.CompleteTx(ctx, tx, changed); return err })
			if err == nil {
				t.Fatal("forged delivery accepted")
			}
			got, err := s.Get(ctx, testNode, p.ResourceID)
			if err != nil || got.State != "pending" {
				t.Fatal("forged delivery mutated placement", err)
			}
		})
	}
	if _, err := pool.Exec(ctx, "UPDATE sync_commands SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1", d.ID); err != nil {
		t.Fatal(err)
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.CompleteTx(ctx, tx, d); return err })
	if !errors.Is(err, ErrWGConflict) || !errors.Is(err, ErrLeaseLost) {
		t.Fatal("expired lease completed", err)
	}

	fresh := wgClaimOne(t, pool, ctx, testNode)
	if fresh.LeaseToken == d.LeaseToken {
		t.Fatal("lease token not renewed")
	}
	wgRemove(t, s, pool, ctx, pending, command(41).ID)
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.CompleteTx(ctx, tx, fresh); return err })
	if !errors.Is(err, ErrLeaseLost) {
		t.Fatal("superseded ensure completed", err)
	}
	got, err := s.Get(ctx, testNode, p.ResourceID)
	if err != nil || got.State != "removing" {
		t.Fatal("superseded delivery changed desired", err)
	}
}

func TestWGProvisionRollsBackBothSecretsQueueAndPlacement(t *testing.T) {
	for _, failure := range []string{"caller", "nonce", "queue"} {
		t.Run(failure, func(t *testing.T) {
			s, pool, ctx := wgDatabase(t)
			p := wgProvision(t, 1)
			wantCommands := 0
			if failure == "nonce" {
				p.PrivateEnvelope.Nonce = p.PSKEnvelope.Nonce
			}
			if failure == "queue" {
				prior := command(4)
				prior.ID = p.CommandID
				mustPublish(t, NewQueue(pool), ctx, prior)
				wantCommands = 1
			}
			callerErr := errors.New("synthetic caller rollback")
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				_, err := s.ProvisionTx(ctx, tx, p)
				if err != nil {
					return err
				}
				if failure == "caller" {
					return callerErr
				}
				return nil
			})
			if failure == "caller" && !errors.Is(err, callerErr) || failure != "caller" && !errors.Is(err, ErrWGConflict) {
				t.Fatal("expected rollback error", err)
			}
			wgCounts(t, pool, ctx, 0, 0, wantCommands)
			if _, err := s.Get(ctx, testNode, p.ResourceID); !errors.Is(err, ErrWGNotFound) {
				t.Fatal("partial placement remained", err)
			}
		})
	}
}

func TestWGDeferredCommitFailureRollsBackProvisionAndACK(t *testing.T) {
	for _, operation := range []string{"provision", "complete"} {
		t.Run(operation, func(t *testing.T) {
			s, pool, ctx := wgDatabase(t)
			p := wgProvision(t, 1)
			var delivery Delivery
			if operation == "complete" {
				wgPut(t, s, pool, ctx, p)
				delivery = wgClaimOne(t, pool, ctx, testNode)
			}
			if _, err := pool.Exec(ctx, `CREATE TABLE wg_commit_parent(id bigint PRIMARY KEY); CREATE TABLE wg_commit_child(id bigint REFERENCES wg_commit_parent(id) DEFERRABLE INITIALLY DEFERRED)`); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if operation == "provision" {
				_, err = s.ProvisionTx(ctx, tx, p)
			} else {
				_, err = s.CompleteTx(ctx, tx, delivery)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, "INSERT INTO wg_commit_child VALUES(999)"); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err == nil {
				t.Fatal("deferred commit unexpectedly succeeded")
			}
			if operation == "provision" {
				wgCounts(t, pool, ctx, 0, 0, 0)
			} else {
				wgCounts(t, pool, ctx, 1, 2, 1)
				v, err := s.Get(ctx, testNode, p.ResourceID)
				if err != nil || v.State != "pending" {
					t.Fatal("failed commit retained active", err)
				}
				var state string
				if err = pool.QueryRow(ctx, "SELECT state FROM sync_commands WHERE id=$1", delivery.ID).Scan(&state); err != nil || state != "leased" {
					t.Fatal("failed commit retained ACK", err)
				}
			}
		})
	}
}

func TestWGStorageFailuresAreSanitizedAndCancellationSeparate(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	wgPut(t, s, pool, ctx, p)
	t.Run("deadline", func(t *testing.T) {
		expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer cancel()
		if _, err := s.Get(expired, testNode, p.ResourceID); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
	t.Run("missing-interface", func(t *testing.T) {
		missing := wgProvision(t, 2)
		missing.InterfaceID = command(2).ID
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, missing); return err })
		if !errors.Is(err, ErrWGNotFound) {
			t.Fatal(err)
		}
	})
	t.Run("missing-placement", func(t *testing.T) {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := s.RemoveVersionTx(ctx, tx, testNode, command(5).ResourceID, command(5).ID, 1, 1)
			return err
		})
		if !errors.Is(err, ErrWGNotFound) {
			t.Fatal(err)
		}
	})
	t.Run("missing-table", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, "ALTER TABLE wireguard_placements RENAME TO private_fixture_row_name"); err != nil {
			t.Fatal(err)
		}
		_, err = s.RemoveVersionTx(ctx, tx, testNode, p.ResourceID, command(77).ID, 1, 1)
		if !errors.Is(err, ErrWGStorage) || strings.Contains(err.Error(), "private_fixture") || strings.Contains(err.Error(), "SELECT") {
			t.Fatal("driver detail escaped", err)
		}
	})
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.RegisterInterfaceTx(ctx, tx, wgInterface()); !errors.Is(err, ErrWGStorage) {
		t.Fatal("closed Tx accepted", err)
	}
	pool.Close()
	if _, err = s.Get(ctx, testNode, p.ResourceID); !errors.Is(err, ErrWGStorage) || errors.Is(err, ErrWGNotFound) {
		t.Fatal("closed pool did not fail closed", err)
	}
}

func TestWGDatabaseConstraints(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	wgPut(t, s, pool, ctx, p)
	for _, tc := range []struct{ name, table, set string }{
		{"interface-null-node", "wireguard_interfaces", "node_id=NULL"},
		{"interface-zero-node", "wireguard_interfaces", "node_id='00000000-0000-0000-0000-000000000000'"},
		{"interface-zero-id", "wireguard_interfaces", "id='00000000-0000-0000-0000-000000000000'"},
		{"interface-family", "wireguard_interfaces", "pool='2001:db8::/64'"},
		{"interface-pool-size", "wireguard_interfaces", "pool='10.0.0.0/8'"},
		{"interface-server-network", "wireguard_interfaces", "server_address='10.77.0.0'"},
		{"interface-server-broadcast", "wireguard_interfaces", "server_address='10.77.0.7'"},
		{"interface-server-outside", "wireguard_interfaces", "server_address='10.78.0.1'"},
		{"interface-server-mask", "wireguard_interfaces", "server_address='10.77.0.1/24'"},
		{"interface-key-null", "wireguard_interfaces", "public_key=NULL"},
		{"interface-key-short", "wireguard_interfaces", "public_key=decode('01','hex')"},
		{"interface-key-zero", "wireguard_interfaces", "public_key=decode(repeat('00',32),'hex')"},
		{"interface-dns-null", "wireguard_interfaces", "dns=NULL"},
		{"interface-dns-item-null", "wireguard_interfaces", "dns=ARRAY[NULL::inet]"},
		{"interface-dns-size", "wireguard_interfaces", "dns=array_fill('1.1.1.1'::inet,ARRAY[9])"},
		{"placement-null-node", "wireguard_placements", "node_id=NULL"},
		{"placement-zero-resource", "wireguard_placements", "resource_id='00000000-0000-0000-0000-000000000000'"},
		{"placement-null-generation", "wireguard_placements", "generation=NULL"},
		{"placement-generation", "wireguard_placements", "generation=2"},
		{"placement-revision", "wireguard_placements", "revision=0"},
		{"placement-credential", "wireguard_placements", "credential_revision=0"},
		{"placement-key-zero", "wireguard_placements", "public_key=decode(repeat('00',32),'hex')"},
		{"placement-address-family", "wireguard_placements", "address_ipv4='2001:db8::1'"},
		{"placement-address-mask", "wireguard_placements", "address_ipv4='10.77.0.2/24'"},
		{"placement-state", "wireguard_placements", "state='unknown'"},
		{"placement-state-revision", "wireguard_placements", "state='retired'"},
		{"placement-psk-null-version", "wireguard_placements", "psk_version=NULL"},
		{"placement-psk-version", "wireguard_placements", "psk_version=0"},
		{"placement-private-version", "wireguard_placements", "private_version=0"},
		{"placement-same-secret", "wireguard_placements", "private_secret_id=psk_secret_id"},
		{"placement-zero-command", "wireguard_placements", "command_id='00000000-0000-0000-0000-000000000000'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, "UPDATE "+tc.table+" SET "+tc.set); return err })
			if err == nil {
				t.Fatal("invalid SQL row accepted")
			}
		})
	}
}

func TestWGMigrationUpgradeFrom0003PreservesExistingData(t *testing.T) {
	pool, ctx := databaseEmpty(t)
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(name text PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_sync.sql", "0002_accounting.sql", "0003_protocol_secrets.sql"} {
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)", name, fmt.Sprintf("%x", sha256.Sum256(body)))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	mustPublish(t, NewQueue(pool), ctx, command(8))
	secretStore, _ := NewSecretStore(pool)
	b := secretBinding()
	_, envelope := encryptedFixture(t, b)
	putSecret(t, secretStore, pool, ctx, b, envelope)
	if _, err := pool.Exec(ctx, "INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) VALUES($1,23,67)", secretID); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal("repeat migration failed", err)
	}
	if got, err := secretStore.Get(ctx, b); err != nil || got != envelope {
		t.Fatal("upgrade changed encrypted secret", err)
	}
	var commands int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM sync_commands").Scan(&commands); err != nil || commands != 1 {
		t.Fatal("upgrade lost queue", err)
	}
	var up, down int64
	if err := pool.QueryRow(ctx, "SELECT upload_bytes,download_bytes FROM accounting_user_totals WHERE user_id=$1", secretID).Scan(&up, &down); err != nil || up != 23 || down != 67 {
		t.Fatal("upgrade lost accounting", err)
	}
	s, _ := NewWireGuardStore(pool)
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, wgInterface()) }); err != nil {
		t.Fatal(err)
	}
	wgPut(t, s, pool, ctx, wgProvision(t, 1))
	wgCounts(t, pool, ctx, 1, 3, 2)
}

func wgFillAdmissionFixture(t *testing.T, pool *pgxpool.Pool, ctx context.Context, iface WGInterface, through int) {
	t.Helper()
	if through < 2 {
		return
	}
	const fixtureCTE = `WITH fixture AS (
	 SELECT n,$1::uuid AS node_input,$2::uuid AS interface_input,$5::uuid AS key_input,
 ('90000000-1111-4111-8111-'||lpad(n::text,12,'0'))::uuid AS resource_id,
 ('91000000-1111-4111-8111-'||lpad(n::text,12,'0'))::uuid AS command_id,
 ('92000000-1111-4111-8111-'||lpad(n::text,12,'0'))::uuid AS psk_id,
 ('93000000-1111-4111-8111-'||lpad(n::text,12,'0'))::uuid AS private_id,
 decode(lpad(to_hex(n::bigint),64,'0'),'hex') AS public_key,
 ($3::inet+(n+1)::bigint) AS address
 FROM generate_series($6::integer,$4::integer) n
 ) `

	queries := []string{
		`INSERT INTO protocol_secrets(secret_id,version,node_id,resource_id,generation,credential_revision,kind,format,key_id,nonce,ciphertext)
 SELECT psk_id,1,$1,resource_id,1,1,'wireguard.psk.v1',1,$5,decode(lpad(to_hex(n::bigint),24,'0'),'hex'),decode(repeat('01',48),'hex') FROM fixture
 UNION ALL SELECT private_id,1,$1,resource_id,1,1,'wireguard.client-private.v1',1,$5,decode(lpad(to_hex((n+65536)::bigint),24,'0'),'hex'),decode(repeat('02',48),'hex') FROM fixture`,
		`INSERT INTO sync_resources(node_id,resource_id,generation,revision,command_id,operation,digest,payload)
 SELECT $1,resource_id,1,1,command_id,'ensure',decode(repeat('00',32),'hex'),'{"fixture":"admission-only"}'::json FROM fixture`,
		`INSERT INTO sync_commands(id,node_id,resource_id,generation,revision,operation,digest,payload,priority,state)
 SELECT command_id,$1,resource_id,1,1,'ensure',decode(repeat('00',32),'hex'),'{"fixture":"admission-only"}'::json,10,'superseded' FROM fixture`,
		`INSERT INTO wireguard_placements(node_id,resource_id,interface_id,generation,revision,credential_revision,public_key,address_ipv4,psk_secret_id,psk_version,private_secret_id,private_version,state,provision_command_id,command_id)
 SELECT $1,resource_id,$2,1,1,1,public_key,address,psk_id,1,private_id,1,'pending',command_id,command_id FROM fixture`,
	}

	const chunkSize = 128
	for from := 2; from <= through; from += chunkSize {
		end := min(from+chunkSize-1, through)
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			for _, sql := range queries {
				if _, err := tx.Exec(ctx, fixtureCTE+sql, iface.NodeID, iface.ID, iface.Pool.Addr().String(), end, "f0000000-1111-4111-8111-111111111111", from); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal("synthetic bounded admission fixture failed", err)
		}
	}
}

func TestWGNativeAdmissionLimitAndExactRetry(t *testing.T) {
	s, pool, fixtureCtx := wgDatabase(t)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(fixtureCtx), 3*time.Minute)
	defer cancel()
	iface := wgInterface()
	iface.ID = "cccccccc-8888-4888-8888-888888888888"
	iface.Pool = netip.MustParsePrefix("10.88.0.0/16")
	iface.ServerAddress = netip.MustParseAddr("10.88.0.1")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal(err)
	}
	p := wgProvision(t, 1)
	p.InterfaceID = iface.ID
	original := wgPut(t, s, pool, ctx, p)
	wgFillAdmissionFixture(t, pool, ctx, iface, wireguard.MaxPeersPerInterface)
	wgCounts(t, pool, ctx, wireguard.MaxPeersPerInterface, 2*wireguard.MaxPeersPerInterface, wireguard.MaxPeersPerInterface)
	if replay := wgPut(t, s, pool, ctx, p); replay.AddressIPv4 != original.AddressIPv4 || replay.Command.ID != original.Command.ID {
		t.Fatal("exact replay rejected or changed at capacity")
	}
	blocked := wgProvision(t, wireguard.MaxPeersPerInterface+1)
	blocked.InterfaceID = iface.ID
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, blocked); return err })
	if !errors.Is(err, ErrWGExhausted) {
		t.Fatal("native capacity over-admitted", err)
	}
	wgCounts(t, pool, ctx, wireguard.MaxPeersPerInterface, 2*wireguard.MaxPeersPerInterface, wireguard.MaxPeersPerInterface)

	disabling := wgSuspend(t, s, pool, ctx, original, command(94).ID)
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, blocked); return err })
	if !errors.Is(err, ErrWGExhausted) {
		t.Fatal("disabling released admission too early", err)
	}
	if v := wgPut(t, s, pool, ctx, p); v.State != "disabling" {
		t.Fatal("old replay changed desired at capacity")
	}
	d := wgClaimOne(t, pool, ctx, testNode)
	if d.ID != disabling.Command.ID {
		t.Fatal("wrong fixture command claimed")
	}
	disabled := wgComplete(t, s, pool, ctx, d)
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, blocked); return err })
	if !errors.Is(err, ErrWGExhausted) {
		t.Fatal("disabled reservation released capacity", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.RemoveVersionTx(ctx, tx, testNode, p.ResourceID, command(95).ID, disabled.Generation, disabled.Revision)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	newPlacement := wgPut(t, s, pool, ctx, blocked)
	if newPlacement.AddressIPv4 != original.AddressIPv4 {
		t.Fatal("retired admission/address not reused")
	}
}

func TestWGNativeAdmissionLastSlotRace(t *testing.T) {
	s, pool, fixtureCtx := wgDatabase(t)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(fixtureCtx), 3*time.Minute)
	defer cancel()
	iface := wgInterface()
	iface.ID = "cccccccc-9999-4999-8999-999999999999"
	iface.Pool = netip.MustParsePrefix("10.88.0.0/16")
	iface.ServerAddress = netip.MustParseAddr("10.88.0.1")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal(err)
	}
	p := wgProvision(t, 1)
	p.InterfaceID = iface.ID
	wgPut(t, s, pool, ctx, p)
	wgFillAdmissionFixture(t, pool, ctx, iface, wireguard.MaxPeersPerInterface-2)
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, n := range []int{wireguard.MaxPeersPerInterface - 1, wireguard.MaxPeersPerInterface} {
		request := wgProvision(t, n)
		request.InterfaceID = iface.ID
		go func(p WGProvision) {
			<-start
			errs <- pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, p); return err })
		}(request)
	}
	close(start)
	wins, full := 0, 0
	for range 2 {
		err := <-errs
		if err == nil {
			wins++
		} else if errors.Is(err, ErrWGExhausted) {
			full++
		} else {
			t.Fatal("unexpected last-slot race", err)
		}
	}
	if wins != 1 || full != 1 {
		t.Fatal("last slot was not exclusive", wins, full)
	}
	wgCounts(t, pool, ctx, wireguard.MaxPeersPerInterface-1, 2*(wireguard.MaxPeersPerInterface-1), wireguard.MaxPeersPerInterface-1)
}

func TestWGLifecycleValidationAndCanonicalInputBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	tx := forbiddenSecretTx{}
	ctx := context.Background()
	p := wgProvision(t, 1)
	base := wgProvisionOperation(p)
	raw, digest, err := encodeWGOperation(base)
	if err != nil || len(raw) > 8192 || digest == ([32]byte{}) {
		t.Fatal("canonical operation failed", err)
	}
	again, againDigest, err := encodeWGOperation(base)
	if err != nil || !bytes.Equal(raw, again) || digest != againDigest {
		t.Fatal("operation encoding unstable")
	}
	for _, tc := range []struct {
		name string
		edit func(*wgOperationInput)
	}{
		{"unknown-kind", func(v *wgOperationInput) { v.Kind = "allow" }},
		{"operation-zero", func(v *wgOperationInput) { v.OperationID = "00000000-0000-0000-0000-000000000000" }},
		{"wrong-node", func(v *wgOperationInput) { v.NodeID = otherNode }},
		{"missing-intent", func(v *wgOperationInput) { v.Intent = nil }},
		{"provision-expected", func(v *wgOperationInput) { v.ExpectedGeneration = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := base
			tc.edit(&changed)
			if _, _, err := encodeWGOperation(changed); !errors.Is(err, ErrWGInvalid) {
				t.Fatal(err)
			}
		})
	}
	for _, kind := range []string{"suspend", "remove"} {
		t.Run(kind+"-generation-zero", func(t *testing.T) {
			var err error
			if kind == "suspend" {
				_, err = s.SuspendTx(ctx, tx, testNode, p.ResourceID, command(121).ID, 0, 1)
			} else {
				_, err = s.RemoveVersionTx(ctx, tx, testNode, p.ResourceID, command(121).ID, 0, 1)
			}
			if !errors.Is(err, ErrWGInvalid) {
				t.Fatal(err)
			}
		})
	}
	t.Run("revision-overflow", func(t *testing.T) {
		if _, err := s.SuspendTx(ctx, tx, testNode, p.ResourceID, command(121).ID, 1, int64(^uint64(0)>>1)); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("resume-generation-overflow", func(t *testing.T) {
		if _, err := s.ResumeTx(ctx, tx, p, int64(^uint64(0)>>1), 2); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("resume-revision", func(t *testing.T) {
		p.Generation = 2
		p.Revision = 2
		if _, err := s.ResumeTx(ctx, tx, p, 1, 2); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("resume-binding", func(t *testing.T) {
		p := wgProvision(t, 1)
		p.Generation = 2
		p.PSKBinding.Generation = 2
		p.PrivateBinding.Generation = 1
		if _, err := s.ResumeTx(ctx, tx, p, 1, 2); !errors.Is(err, ErrWGInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.SuspendTx(cancelled, tx, testNode, p.ResourceID, command(121).ID, 1, 1); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func wgSuspend(t *testing.T, s *WireGuardStore, pool *pgxpool.Pool, ctx context.Context, v WGPlacement, id string) WGPlacement {
	t.Helper()
	var out WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		out, err = s.SuspendTx(ctx, tx, v.NodeID, v.ResourceID, id, v.Generation, v.Revision)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wgLifecycleSetup(t *testing.T) (*WireGuardStore, *pgxpool.Pool, context.Context, WGProvision, *secretbox.Box, WGPlacement) {
	t.Helper()
	s, pool, ctx := wgDatabase(t)
	p := wgProvision(t, 1)
	keys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Clear()
	p.PublicKey = keys.PublicKey
	box, err := secretbox.New(map[string][32]byte{secretKeyID: {17, 34, 91}}, secretKeyID)
	if err != nil {
		t.Fatal(err)
	}
	p.PSKEnvelope, err = box.Seal(p.PSKBinding, keys.PresharedKey)
	if err != nil {
		t.Fatal(err)
	}
	p.PrivateEnvelope, err = box.Seal(p.PrivateBinding, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	wgPut(t, s, pool, ctx, p)
	active := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	return s, pool, ctx, p, box, active
}

func wgResumeIntent(t *testing.T, s *WireGuardStore, ctx context.Context, v WGPlacement, old WGProvision, box *secretbox.Box, id string) WGProvision {
	t.Helper()
	pskBinding, privateBinding := old.PSKBinding, old.PrivateBinding
	pskBinding.Generation = v.Generation
	pskBinding.CredentialRevision = v.CredentialRevision
	pskBinding.Version = v.PSKRef.Version
	privateBinding.Generation = v.Generation
	privateBinding.CredentialRevision = v.CredentialRevision
	privateBinding.Version = v.PrivateRef.Version
	pskEnvelope, err := s.secrets.Get(ctx, pskBinding)
	if err != nil {
		t.Fatal(err)
	}
	privateEnvelope, err := s.secrets.Get(ctx, privateBinding)
	if err != nil {
		t.Fatal(err)
	}
	psk, err := box.Open(pskBinding, pskEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(psk[:])
	private, err := box.Open(privateBinding, privateEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	if wireguard.ValidateClientKeys(wireguard.ClientKeys{PrivateKey: private, PublicKey: v.PublicKey, PresharedKey: psk}) != nil {
		t.Fatal("stored client pair invalid")
	}
	p := old
	p.CommandID = id
	p.Generation = v.Generation + 1
	p.Revision = 1
	p.CredentialRevision = v.CredentialRevision
	p.PSKBinding = pskBinding
	p.PrivateBinding = privateBinding
	p.PSKBinding.Generation = p.Generation
	p.PrivateBinding.Generation = p.Generation
	p.PSKBinding.Version++
	p.PrivateBinding.Version++
	p.PSKEnvelope, err = box.Seal(p.PSKBinding, psk)
	if err != nil {
		t.Fatal(err)
	}
	p.PrivateEnvelope, err = box.Seal(p.PrivateBinding, private)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func wgResume(t *testing.T, s *WireGuardStore, pool *pgxpool.Pool, ctx context.Context, p WGProvision, expected WGPlacement) WGPlacement {
	t.Helper()
	var out WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		out, err = s.ResumeTx(ctx, tx, p, expected.Generation, expected.Revision)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wgOperationCount(t *testing.T, pool *pgxpool.Pool, ctx context.Context, want int) {
	t.Helper()
	var got int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM wireguard_operations").Scan(&got); err != nil || got != want {
		t.Fatal("operation ledger count", got, want, err)
	}
}

func TestWGLifecycleSuspendResumePreservesIdentityAndPlaintext(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	initialACK := wgClaimReplayDelivery(t, pool, ctx, initial.CommandID)
	disabling := wgSuspend(t, s, pool, ctx, active, command(131).ID)
	if disabling.State != "disabling" || disabling.Generation != 1 || disabling.Revision != 2 {
		t.Fatal("wrong disabling state")
	}
	suspendACK := wgClaimOne(t, pool, ctx, testNode)
	disabled := wgComplete(t, s, pool, ctx, suspendACK)
	if disabled.State != "disabled" || disabled.AddressIPv4 != active.AddressIPv4 || disabled.PublicKey != active.PublicKey || disabled.PSKRef != active.PSKRef || disabled.PrivateRef != active.PrivateRef {
		t.Fatal("suspend released or changed reserved identity")
	}
	resume := wgResumeIntent(t, s, ctx, disabled, initial, box, command(132).ID)
	pending := wgResume(t, s, pool, ctx, resume, disabled)
	if pending.State != "pending" || pending.Generation != 2 || pending.Revision != 1 || pending.CredentialRevision != active.CredentialRevision || pending.AddressIPv4 != active.AddressIPv4 || pending.PublicKey != active.PublicKey || pending.PSKRef.ID != active.PSKRef.ID || pending.PSKRef.Version != active.PSKRef.Version+1 || pending.PrivateRef.ID != active.PrivateRef.ID || pending.PrivateRef.Version != active.PrivateRef.Version+1 {
		t.Fatal("resume changed identity or wrong fence")
	}
	for _, pair := range []struct {
		oldBinding, newBinding   secretbox.Binding
		oldEnvelope, newEnvelope secretbox.Envelope
	}{{initial.PSKBinding, resume.PSKBinding, initial.PSKEnvelope, resume.PSKEnvelope}, {initial.PrivateBinding, resume.PrivateBinding, initial.PrivateEnvelope, resume.PrivateEnvelope}} {
		oldPlain, err := box.Open(pair.oldBinding, pair.oldEnvelope)
		if err != nil {
			t.Fatal(err)
		}
		newPlain, err := box.Open(pair.newBinding, pair.newEnvelope)
		if err != nil {
			clear(oldPlain[:])
			t.Fatal(err)
		}
		equal := oldPlain == newPlain
		clear(oldPlain[:])
		clear(newPlain[:])
		if !equal {
			t.Fatal("resume regenerated client material")
		}
	}

	if got := wgPut(t, s, pool, ctx, initial); got.Generation != 2 || got.State != "pending" {
		t.Fatal("initial request replay changed generation")
	}
	if got := wgSuspend(t, s, pool, ctx, active, command(131).ID); got.Generation != 2 || got.Command.ID != resume.CommandID {
		t.Fatal("old suspend replay changed generation")
	}
	for _, d := range []Delivery{initialACK, suspendACK} {
		if got := wgComplete(t, s, pool, ctx, d); got.Generation != 2 || got.State != "pending" {
			t.Fatal("old ACK changed resumed state")
		}
	}
	if got := wgResume(t, s, pool, ctx, resume, disabled); got.Generation != 2 || got.Command.ID != resume.CommandID {
		t.Fatal("resume retry changed desired")
	}
	newACK := wgClaimOne(t, pool, ctx, testNode)
	running := wgComplete(t, s, pool, ctx, newACK)
	if running.State != "active" || running.Generation != 2 {
		t.Fatal("resumed ensure not active")
	}
	wgCounts(t, pool, ctx, 1, 4, 3)
	wgOperationCount(t, pool, ctx, 3)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, command(133).ID, 1, 1)
		return err
	})
	if !errors.Is(err, ErrWGConflict) {
		t.Fatal("generation-one remove deleted generation two", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, command(134).ID, running.Generation, running.Revision)
		return err
	})
	if err != nil {
		t.Fatal("control: a remove naming the live generation was refused", err)
	}
}

func wgClaimReplayDelivery(t *testing.T, pool *pgxpool.Pool, ctx context.Context, id string) Delivery {
	t.Helper()
	var d Delivery
	err := pool.QueryRow(ctx, `SELECT id::text,node_id::text,resource_id::text,generation,revision,operation,payload,digest,completed_lease_token::text FROM sync_commands WHERE id=$1 AND state='applied'`, id).Scan(&d.ID, &d.NodeID, &d.ResourceID, &d.Generation, &d.Revision, &d.Operation, &d.Payload, &d.Digest, &d.LeaseToken)
	if err != nil {
		t.Fatal("applied proof fixture missing", err)
	}
	return d
}

func TestWGLifecycleDisabledReservesAddressKeyAndCapacity(t *testing.T) {
	s, pool, ctx, initial, _, active := wgLifecycleSetup(t)
	wgSuspend(t, s, pool, ctx, active, command(141).ID)
	disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	other := wgProvision(t, 2)
	other.PublicKey = disabled.PublicKey
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, other); return err })
	if !errors.Is(err, ErrWGConflict) {
		t.Fatal("disabled public key reused", err)
	}
	other = wgProvision(t, 2)
	next := wgPut(t, s, pool, ctx, other)
	if next.AddressIPv4 == disabled.AddressIPv4 {
		t.Fatal("disabled address reused")
	}
	var predicate string
	if err := pool.QueryRow(ctx, "SELECT pg_get_expr(indpred,indrelid) FROM pg_index WHERE indexrelid='wireguard_live_address'::regclass").Scan(&predicate); err != nil || !strings.Contains(predicate, "retired") {
		t.Fatal("live index missing disabled reservation", err)
	}
	if got := wgPut(t, s, pool, ctx, initial); got.State != "disabled" {
		t.Fatal("initial replay revived disabled account")
	}
	wgCounts(t, pool, ctx, 2, 4, 3)
}

func TestWGLifecycleDeleteDisabledHasRealProofWithoutEnqueue(t *testing.T) {
	s, pool, ctx, initial, _, active := wgLifecycleSetup(t)
	wgSuspend(t, s, pool, ctx, active, command(151).ID)
	removeACK := wgClaimOne(t, pool, ctx, testNode)
	disabled := wgComplete(t, s, pool, ctx, removeACK)
	deleteID := command(152).ID
	var retired WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		retired, err = s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, deleteID, disabled.Generation, disabled.Revision)
		return err
	})
	if err != nil || retired.State != "retired" || retired.Command.ID != disabled.Command.ID {
		t.Fatal("disabled deletion invented a new native command", err)
	}
	var proof string
	if err = pool.QueryRow(ctx, "SELECT command_proof_id::text FROM wireguard_operations WHERE id=$1", deleteID).Scan(&proof); err != nil || proof != removeACK.ID {
		t.Fatal("operation lacks real remove proof", err)
	}
	items, err := NewQueue(pool).Claim(ctx, testNode, 10, time.Minute)
	if err != nil || len(items) != 0 {
		t.Fatal("disabled delete enqueued native work", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		v, err := s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, deleteID, disabled.Generation, disabled.Revision)
		if err == nil && (v.State != "retired" || v.Command.ID != removeACK.ID) {
			t.Fatal("delete replay changed proof")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := wgComplete(t, s, pool, ctx, removeACK); got.State != "retired" {
		t.Fatal("old remove ACK revived deleted account")
	}
	newAccount := wgPut(t, s, pool, ctx, wgProvision(t, 2))
	if newAccount.AddressIPv4 != retired.AddressIPv4 {
		t.Fatal("delete did not release address")
	}
	wgCounts(t, pool, ctx, 2, 4, 3)
	wgOperationCount(t, pool, ctx, 4)
}

func TestWGLifecycleCASPartialStatesAndImmutableResume(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	disabling := wgSuspend(t, s, pool, ctx, active, command(161).ID)
	t.Run("delete-during-disabling", func(t *testing.T) {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, command(162).ID, disabling.Generation, disabling.Revision)
			return err
		})
		if !errors.Is(err, ErrWGConflict) {
			t.Fatal("partial suspend acknowledged early", err)
		}
	})
	disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	resume := wgResumeIntent(t, s, ctx, disabled, initial, box, command(163).ID)
	for _, tc := range []struct {
		name     string
		edit     func(*WGProvision)
		gen, rev int64
	}{
		{"cas-generation", func(*WGProvision) {}, 2, 2},
		{"cas-revision", func(*WGProvision) {}, 1, 1},
		{"public-key", func(v *WGProvision) { v.PublicKey[8] ^= 1 }, 1, 2},
		{"interface", func(v *WGProvision) { v.InterfaceID = command(99).ID }, 1, 2},
		{"credential", func(v *WGProvision) {
			v.CredentialRevision = 2
			v.PSKBinding.CredentialRevision = 2
			v.PrivateBinding.CredentialRevision = 2
		}, 1, 2},
		{"psk-id", func(v *WGProvision) { v.PSKBinding.SecretID = command(99).ID }, 1, 2},
		{"private-id", func(v *WGProvision) { v.PrivateBinding.SecretID = command(99).ID }, 1, 2},
		{"psk-version", func(v *WGProvision) { v.PSKBinding.Version++ }, 1, 2},
		{"private-version", func(v *WGProvision) { v.PrivateBinding.Version++ }, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := resume
			tc.edit(&changed)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ResumeTx(ctx, tx, changed, tc.gen, tc.rev); return err })
			if err == nil {
				t.Fatal("invalid resume accepted")
			}
			wgCounts(t, pool, ctx, 1, 2, 2)
			wgOperationCount(t, pool, ctx, 2)
		})
	}
	pending := wgResume(t, s, pool, ctx, resume, disabled)

	var removing WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		removing, err = s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, command(164).ID, pending.Generation, pending.Revision)
		return err
	})
	if err != nil || removing.State != "removing" {
		t.Fatal("resume-pending delete not determined", err)
	}
	wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	got, err := s.Get(ctx, testNode, initial.ResourceID)
	if err != nil || got.State != "retired" || got.Generation != 2 {
		t.Fatal("versioned delete did not retire resumed generation", err)
	}
}

func TestWGLifecycleRollbackAtEveryTransition(t *testing.T) {
	for _, operation := range []string{"suspend", "disable-complete", "resume", "delete-disabled"} {
		t.Run(operation, func(t *testing.T) {
			s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
			expected := active
			wantCommands, wantSecrets, wantOps := 1, 2, 1
			var d Delivery
			var resume WGProvision
			if operation != "suspend" {
				expected = wgSuspend(t, s, pool, ctx, active, command(171).ID)
				wantCommands, wantOps = 2, 2
				d = wgClaimOne(t, pool, ctx, testNode)
				if operation != "disable-complete" {
					expected = wgComplete(t, s, pool, ctx, d)
				}
				if operation == "resume" {
					resume = wgResumeIntent(t, s, ctx, expected, initial, box, command(172).ID)
				}
			}
			rollback := errors.New("synthetic lifecycle rollback")
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				var err error
				switch operation {
				case "suspend":
					_, err = s.SuspendTx(ctx, tx, testNode, initial.ResourceID, command(171).ID, 1, 1)
				case "disable-complete":
					_, err = s.CompleteTx(ctx, tx, d)
				case "resume":
					_, err = s.ResumeTx(ctx, tx, resume, 1, 2)
				case "delete-disabled":
					_, err = s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, command(173).ID, 1, 2)
				}
				if err != nil {
					return err
				}
				return rollback
			})
			if !errors.Is(err, rollback) {
				t.Fatal("transition did not reach rollback", err)
			}
			got, err := s.Get(ctx, testNode, initial.ResourceID)
			if err != nil || got.State != expected.State || got.Generation != expected.Generation || got.Revision != expected.Revision || got.Command.ID != expected.Command.ID {
				t.Fatal("rollback changed placement", err)
			}
			wgCounts(t, pool, ctx, 1, wantSecrets, wantCommands)
			wgOperationCount(t, pool, ctx, wantOps)
			if operation == "disable-complete" {
				var state string
				if err := pool.QueryRow(ctx, "SELECT state FROM sync_commands WHERE id=$1", d.ID).Scan(&state); err != nil || state != "leased" {
					t.Fatal("ACK escaped rollback", err)
				}
			}
		})
	}
}

func TestWGLifecycleLedgerReplayConflictAndCorruption(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	wgSuspend(t, s, pool, ctx, active, command(181).ID)
	disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	resume := wgResumeIntent(t, s, ctx, disabled, initial, box, command(182).ID)
	wgResume(t, s, pool, ctx, resume, disabled)
	t.Run("same-id-new-envelope-conflicts", func(t *testing.T) {
		changed := resume
		changed.PSKEnvelope.Nonce[3] ^= 1
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ResumeTx(ctx, tx, changed, 1, 2); return err })
		if !errors.Is(err, ErrWGConflict) {
			t.Fatal("resealed request accepted as retry", err)
		}
	})
	t.Run("same-id-other-kind-conflicts", func(t *testing.T) {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := s.SuspendTx(ctx, tx, testNode, initial.ResourceID, resume.CommandID, 2, 1)
			return err
		})
		if !errors.Is(err, ErrWGConflict) {
			t.Fatal("operation kind changed", err)
		}
	})
	for _, tc := range []struct{ name, set string }{
		{"digest", "input_digest=decode(repeat('01',32),'hex')"},
		{"kind", "kind='remove'"},
		{"noncanonical-json", "input_json=(' '||input_json::text)::json"},
		{"unknown-json-field", "input_json=(input_json::jsonb||'{\"unknown\":1}'::jsonb)::json"},
		{"proof", "command_proof_id='" + initial.CommandID + "'::uuid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, "UPDATE wireguard_operations SET "+tc.set+" WHERE id=$1", resume.CommandID); err != nil {
				t.Fatal(err)
			}
			if _, err = s.ResumeTx(ctx, tx, resume, 1, 2); !errors.Is(err, ErrWGStorage) {
				t.Fatal("corrupt ledger accepted or treated as ordinary conflict", err)
			}
		})
	}
	for _, tc := range []struct{ name, set string }{
		{"zero-digest", "input_digest=decode(repeat('00',32),'hex')"},
		{"short-digest", "input_digest=decode('01','hex')"},
		{"unknown-kind", "kind='bypass'"},
		{"array-input", "input_json='[]'::json"},
		{"oversized-input", "input_json=json_build_object('padding',repeat('x',8193))"},
		{"null-input", "input_json=NULL"},
	} {
		t.Run("sql-"+tc.name, func(t *testing.T) {
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, "UPDATE wireguard_operations SET "+tc.set+" WHERE id=$1", resume.CommandID)
				return err
			})
			if err == nil {
				t.Fatal("invalid ledger SQL row accepted")
			}
		})
	}
	wgCounts(t, pool, ctx, 1, 4, 3)
	wgOperationCount(t, pool, ctx, 3)
}

func TestWGLifecycleResumeRequiresAppliedRemoveAndProtectsVersionOverflow(t *testing.T) {
	t.Run("missing-applied-proof", func(t *testing.T) {
		s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
		wgSuspend(t, s, pool, ctx, active, command(191).ID)
		disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
		resume := wgResumeIntent(t, s, ctx, disabled, initial, box, command(192).ID)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, "UPDATE sync_commands SET state='superseded',completed_lease_token=NULL WHERE id=$1", disabled.Command.ID); err != nil {
			t.Fatal(err)
		}
		if _, err = s.ResumeTx(ctx, tx, resume, 1, 2); !errors.Is(err, ErrWGStorage) {
			t.Fatal("resume lacked applied remove receipt", err)
		}
	})
	t.Run("secret-version-overflow", func(t *testing.T) {
		s, pool, ctx := wgDatabase(t)
		p := wgProvision(t, 1)
		p.PSKBinding.Version = int64(^uint64(0) >> 1)
		p.PrivateBinding.Version = p.PSKBinding.Version
		_, p.PSKEnvelope = encryptedFixture(t, p.PSKBinding)
		_, p.PrivateEnvelope = encryptedFixture(t, p.PrivateBinding)
		v := wgPut(t, s, pool, ctx, p)
		v = wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
		wgSuspend(t, s, pool, ctx, v, command(193).ID)
		disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
		candidate := p
		candidate.CommandID = command(194).ID
		candidate.Generation = 2
		candidate.PSKBinding.Generation = 2
		candidate.PrivateBinding.Generation = 2
		candidate.PSKBinding.Version = 1
		candidate.PrivateBinding.Version = 1
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := s.ResumeTx(ctx, tx, candidate, disabled.Generation, disabled.Revision)
			return err
		})
		if !errors.Is(err, ErrWGInvalid) {
			t.Fatal("secret version wrapped", err)
		}
		wgCounts(t, pool, ctx, 1, 2, 2)
		wgOperationCount(t, pool, ctx, 2)
	})
}

func TestWGLifecycleConcurrentResumeIdempotencyAndConflict(t *testing.T) {
	for _, same := range []bool{true, false} {
		name := "different-operation"
		if same {
			name = "exact-replay"
		}
		t.Run(name, func(t *testing.T) {
			s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
			wgSuspend(t, s, pool, ctx, active, command(201).ID)
			disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
			a := wgResumeIntent(t, s, ctx, disabled, initial, box, command(202).ID)
			b := a
			if !same {
				b = wgResumeIntent(t, s, ctx, disabled, initial, box, command(203).ID)
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			for _, p := range []WGProvision{a, b} {
				go func(p WGProvision) {
					<-start
					results <- pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ResumeTx(ctx, tx, p, 1, 2); return err })
				}(p)
			}
			close(start)
			passed, conflict := 0, 0
			for range 2 {
				err := <-results
				if err == nil {
					passed++
				} else if errors.Is(err, ErrWGConflict) {
					conflict++
				} else {
					t.Fatal("unexpected concurrent resume outcome", err)
				}
			}
			if same && (passed != 2 || conflict != 0) || !same && (passed != 1 || conflict != 1) {
				t.Fatal("resume race lost idempotency/CAS", passed, conflict)
			}
			wgCounts(t, pool, ctx, 1, 4, 3)
			wgOperationCount(t, pool, ctx, 3)
		})
	}
}

func wgRekeyIntent(t *testing.T, v WGPlacement, prior WGProvision, box *secretbox.Box, id string) WGProvision {
	t.Helper()
	keys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Clear()
	p := prior
	p.CommandID = id
	p.Generation = v.Generation + 1
	p.Revision = 1
	p.CredentialRevision = v.CredentialRevision + 1
	p.PublicKey = keys.PublicKey
	p.PSKBinding.Generation = p.Generation
	p.PrivateBinding.Generation = p.Generation
	p.PSKBinding.CredentialRevision = p.CredentialRevision
	p.PrivateBinding.CredentialRevision = p.CredentialRevision
	p.PSKBinding.Version = v.PSKRef.Version + 1
	p.PrivateBinding.Version = v.PrivateRef.Version + 1
	p.PSKEnvelope, err = box.Seal(p.PSKBinding, keys.PresharedKey)
	if err != nil {
		t.Fatal(err)
	}
	p.PrivateEnvelope, err = box.Seal(p.PrivateBinding, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWGRekeyValidationBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	tx := forbiddenSecretTx{}
	base := wgProvision(t, 1)
	base.Generation = 2
	base.CredentialRevision = 2
	base.PSKBinding.Generation = 2
	base.PrivateBinding.Generation = 2
	base.PSKBinding.CredentialRevision = 2
	base.PrivateBinding.CredentialRevision = 2
	base.PSKBinding.Version = 2
	base.PrivateBinding.Version = 2
	removeID := command(231).ID
	for _, tc := range []struct {
		name string
		edit func(*WGProvision, *string, *int64, *int64)
	}{
		{"same-command-id", func(p *WGProvision, id *string, _ *int64, _ *int64) { *id = p.CommandID }},
		{"remove-id", func(_ *WGProvision, id *string, _ *int64, _ *int64) { *id = "" }},
		{"generation-zero", func(_ *WGProvision, _ *string, g *int64, _ *int64) { *g = 0 }},
		{"generation-overflow", func(_ *WGProvision, _ *string, g *int64, _ *int64) { *g = int64(^uint64(0) >> 1) }},
		{"revision-overflow", func(_ *WGProvision, _ *string, _ *int64, r *int64) { *r = int64(^uint64(0) >> 1) }},
		{"new-generation", func(p *WGProvision, _ *string, _ *int64, _ *int64) {
			p.Generation = 3
			p.PSKBinding.Generation = 3
			p.PrivateBinding.Generation = 3
		}},
		{"new-revision", func(p *WGProvision, _ *string, _ *int64, _ *int64) { p.Revision = 2 }},
		{"binding", func(p *WGProvision, _ *string, _ *int64, _ *int64) { p.PSKBinding.CredentialRevision = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, id, g, r := base, removeID, int64(1), int64(1)
			tc.edit(&p, &id, &g, &r)
			if _, err := s.RekeyTx(context.Background(), tx, p, id, g, r); !errors.Is(err, ErrWGInvalid) {
				t.Fatal(err)
			}
		})
	}
}

func wgRekey(t *testing.T, s *WireGuardStore, pool *pgxpool.Pool, ctx context.Context, p WGProvision, id string, old WGPlacement) WGPlacement {
	t.Helper()
	var v WGPlacement
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		v, err = s.RekeyTx(ctx, tx, p, id, old.Generation, old.Revision)
		return err
	})
	if err != nil {
		t.Fatal("rekey request failed", err)
	}
	return v
}

func wgRekeyPhase(t *testing.T, pool *pgxpool.Pool, ctx context.Context, id, want string) {
	t.Helper()
	var phase string
	if err := pool.QueryRow(ctx, "SELECT phase FROM wireguard_rekeys WHERE operation_id=$1", id).Scan(&phase); err != nil || phase != want {
		t.Fatal("rekey phase mismatch", phase, want, err)
	}
}

func wgKeyClaimCount(t *testing.T, pool *pgxpool.Pool, ctx context.Context, want int) {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM wireguard_key_claims").Scan(&count); err != nil || count != want {
		t.Fatal("key registry count mismatch", count, want, err)
	}
}

func TestWGRekeyOrderedPublicationAndHistoricalProofs(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	firstACK := wgClaimReplayDelivery(t, pool, ctx, initial.CommandID)
	intent := wgRekeyIntent(t, active, initial, box, command(241).ID)
	removeID := command(242).ID
	removing := wgRekey(t, s, pool, ctx, intent, removeID, active)
	if removing.State != "rekey_removing" || removing.Generation != active.Generation || removing.Revision != active.Revision+1 || removing.PublicKey != active.PublicKey || removing.CredentialRevision != active.CredentialRevision || removing.AddressIPv4 != active.AddressIPv4 || removing.PSKRef != active.PSKRef {
		t.Fatal("prepared request changed current identity before remove ACK")
	}
	wgCounts(t, pool, ctx, 1, 4, 2)
	wgOperationCount(t, pool, ctx, 2)
	wgKeyClaimCount(t, pool, ctx, 2)
	wgRekeyPhase(t, pool, ctx, removeID, "removing")
	var futureExists bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sync_commands WHERE id=$1)", intent.CommandID).Scan(&futureExists); err != nil || futureExists {
		t.Fatal("new ensure published before remove receipt", err)
	}
	var prepared wgRekeyPrepared
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { var err error; prepared, err = readWGRekey(ctx, tx, removeID); return err })
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewQueue(pool).Publish(ctx, prepared.Command); !errors.Is(err, ErrConflict) {
		t.Fatal("early exact generic ensure accepted", err)
	}
	wgCounts(t, pool, ctx, 1, 4, 2)
	wgRekeyPhase(t, pool, ctx, removeID, "removing")
	for _, state := range []string{"removing", "ensuring"} {
		if state == "ensuring" {
			break
		}
		for _, operation := range []string{"suspend", "remove", "resume", "another-rekey"} {
			t.Run(state+"-"+operation, func(t *testing.T) {
				err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
					var err error
					switch operation {
					case "suspend":
						_, err = s.SuspendTx(ctx, tx, testNode, initial.ResourceID, command(243).ID, removing.Generation, removing.Revision)
					case "remove":
						_, err = s.RemoveVersionTx(ctx, tx, testNode, initial.ResourceID, command(243).ID, removing.Generation, removing.Revision)
					case "resume":
						p := intent
						p.CredentialRevision = active.CredentialRevision
						p.PSKBinding.CredentialRevision = p.CredentialRevision
						p.PrivateBinding.CredentialRevision = p.CredentialRevision
						_, err = s.ResumeTx(ctx, tx, p, removing.Generation, removing.Revision)
					case "another-rekey":
						p := intent
						p.CommandID = command(244).ID
						_, err = s.RekeyTx(ctx, tx, p, command(245).ID, removing.Generation, removing.Revision)
					}
					return err
				})
				if !errors.Is(err, ErrWGConflict) {
					t.Fatal("in-flight transition mutated", err)
				}
			})
		}
	}
	oldRemove := wgClaimOne(t, pool, ctx, testNode)
	if oldRemove.ID != removeID || oldRemove.Operation != "remove" {
		t.Fatal("wrong first phase delivery")
	}
	pending := wgComplete(t, s, pool, ctx, oldRemove)
	if pending.State != "pending" || pending.Generation != 2 || pending.Revision != 1 || pending.CredentialRevision != 2 || pending.PublicKey != intent.PublicKey || pending.PublicKey == active.PublicKey || pending.AddressIPv4 != active.AddressIPv4 || pending.PSKRef.Version != 2 || pending.PrivateRef.Version != 2 || pending.Command.ID != intent.CommandID {
		t.Fatal("remove ACK did not atomically switch prepared identity")
	}
	wgCounts(t, pool, ctx, 1, 4, 3)
	wgOperationCount(t, pool, ctx, 3)
	wgKeyClaimCount(t, pool, ctx, 1)
	wgRekeyPhase(t, pool, ctx, removeID, "ensuring")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.SuspendTx(ctx, tx, testNode, initial.ResourceID, command(246).ID, pending.Generation, pending.Revision)
		return err
	}); !errors.Is(err, ErrWGConflict) {
		t.Fatal("pending rekey ensure was superseded", err)
	}
	newEnsure := wgClaimOne(t, pool, ctx, testNode)
	if newEnsure.ID != intent.CommandID {
		t.Fatal("prepared ensure identity changed")
	}
	running := wgComplete(t, s, pool, ctx, newEnsure)
	if running.State != "active" || running.PublicKey != intent.PublicKey {
		t.Fatal("new ensure ACK did not activate")
	}
	wgRekeyPhase(t, pool, ctx, removeID, "active")
	pskEnvelope, err := s.secrets.Get(ctx, intent.PSKBinding)
	if err != nil {
		t.Fatal(err)
	}
	privateEnvelope, err := s.secrets.Get(ctx, intent.PrivateBinding)
	if err != nil {
		t.Fatal(err)
	}
	psk, err := box.Open(intent.PSKBinding, pskEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(psk[:])
	private, err := box.Open(intent.PrivateBinding, privateEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	if wireguard.ValidateClientKeys(wireguard.ClientKeys{PrivateKey: private, PublicKey: running.PublicKey, PresharedKey: psk}) != nil {
		t.Fatal("current encrypted private/public identity mismatched")
	}
	oldPrivate, err := box.Open(initial.PrivateBinding, initial.PrivateEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	oldPublic, err := wireguard.PublicFromPrivate(oldPrivate)
	clear(oldPrivate[:])
	if err != nil || oldPublic == running.PublicKey {
		t.Fatal("old client identity remained current")
	}
	if got := wgPut(t, s, pool, ctx, initial); got.PublicKey != running.PublicKey || got.Generation != 2 {
		t.Fatal("initial historical request corrupted rekeyed placement")
	}
	if got := wgRekey(t, s, pool, ctx, intent, removeID, active); got.Command.ID != intent.CommandID || got.State != "active" {
		t.Fatal("completed rekey replay changed state")
	}
	for _, d := range []Delivery{firstACK, oldRemove, newEnsure} {
		if got := wgComplete(t, s, pool, ctx, d); got.State != "active" || got.PublicKey != intent.PublicKey || got.Command.ID != intent.CommandID {
			t.Fatal("old identity ACK changed current peer")
		}
	}
	wgCounts(t, pool, ctx, 1, 4, 3)
	wgOperationCount(t, pool, ctx, 3)
}

func mustWGTx(t *testing.T, pool *pgxpool.Pool, ctx context.Context) pgx.Tx {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func TestWGRekeyRollbackAtRequestAndBothACKs(t *testing.T) {
	for _, stage := range []string{"request", "old-ack", "new-ack"} {
		t.Run(stage, func(t *testing.T) {
			s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
			intent := wgRekeyIntent(t, active, initial, box, command(251).ID)
			removeID := command(252).ID
			expected := active
			secrets, commands, ops, claims := 2, 1, 1, 1
			var d Delivery
			if stage != "request" {
				expected = wgRekey(t, s, pool, ctx, intent, removeID, active)
				secrets, commands, ops, claims = 4, 2, 2, 2
				d = wgClaimOne(t, pool, ctx, testNode)
				if stage == "new-ack" {
					expected = wgComplete(t, s, pool, ctx, d)
					commands, ops, claims = 3, 3, 1
					d = wgClaimOne(t, pool, ctx, testNode)
				}
			}
			rollback := errors.New("synthetic rekey rollback")
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				var err error
				if stage == "request" {
					_, err = s.RekeyTx(ctx, tx, intent, removeID, active.Generation, active.Revision)
				} else {
					_, err = s.CompleteTx(ctx, tx, d)
				}
				if err != nil {
					return err
				}
				return rollback
			})
			if !errors.Is(err, rollback) {
				t.Fatal("did not reach rollback point", err)
			}
			got, err := s.Get(ctx, testNode, initial.ResourceID)
			if err != nil || got.State != expected.State || got.Generation != expected.Generation || got.PublicKey != expected.PublicKey || got.Command.ID != expected.Command.ID {
				t.Fatal("rekey rollback changed placement", err)
			}
			wgCounts(t, pool, ctx, 1, secrets, commands)
			wgOperationCount(t, pool, ctx, ops)
			wgKeyClaimCount(t, pool, ctx, claims)
			if stage != "request" {
				var state string
				if err := pool.QueryRow(ctx, "SELECT state FROM sync_commands WHERE id=$1", d.ID).Scan(&state); err != nil || state != "leased" {
					t.Fatal("ACK escaped rollback", err)
				}
			}
		})
	}
}

func TestWGRekeyRepeatedThenSuspendResumeDelete(t *testing.T) {
	s, pool, ctx, initial, box, current := wgLifecycleSetup(t)
	prior := initial
	var oldACKs []Delivery
	for n := 0; n < 2; n++ {
		intent := wgRekeyIntent(t, current, prior, box, command(261+n*2).ID)
		wgRekey(t, s, pool, ctx, intent, command(262+n*2).ID, current)
		remove := wgClaimOne(t, pool, ctx, testNode)
		wgComplete(t, s, pool, ctx, remove)
		ensure := wgClaimOne(t, pool, ctx, testNode)
		current = wgComplete(t, s, pool, ctx, ensure)
		oldACKs = append(oldACKs, remove, ensure)
		prior = intent
	}
	if current.Generation != 3 || current.CredentialRevision != 3 {
		t.Fatal("repeated rekey fence did not advance")
	}
	for _, ack := range oldACKs {
		if got := wgComplete(t, s, pool, ctx, ack); got.Generation != 3 || got.PublicKey != prior.PublicKey {
			t.Fatal("historical repeated rekey proof changed current")
		}
	}
	wgSuspend(t, s, pool, ctx, current, command(266).ID)
	disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	resume := wgResumeIntent(t, s, ctx, disabled, prior, box, command(267).ID)
	wgResume(t, s, pool, ctx, resume, disabled)
	current = wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	if current.Generation != 4 || current.CredentialRevision != 3 || current.PublicKey != prior.PublicKey {
		t.Fatal("post-rekey resume changed identity")
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.RemoveVersionTx(ctx, tx, testNode, current.ResourceID, command(268).ID, current.Generation, current.Revision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	retired := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	if retired.State != "retired" {
		t.Fatal("post-rekey delete failed")
	}
	wgKeyClaimCount(t, pool, ctx, 0)
	if got := wgPut(t, s, pool, ctx, initial); got.State != "retired" || got.PublicKey != retired.PublicKey {
		t.Fatal("old initial request revived final tombstone")
	}
}

func TestWGRekeyImmutableInputIDsAndPendingKeyReservation(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	intent := wgRekeyIntent(t, active, initial, box, command(271).ID)
	removeID := command(272).ID
	for _, tc := range []struct {
		name string
		edit func(*WGProvision, *string)
	}{
		{"same-key", func(p *WGProvision, _ *string) { p.PublicKey = active.PublicKey }},
		{"server-key", func(p *WGProvision, _ *string) { p.PublicKey = wgInterface().PublicKey }},
		{"credential-not-incremented", func(p *WGProvision, _ *string) {
			p.CredentialRevision = 1
			p.PSKBinding.CredentialRevision = 1
			p.PrivateBinding.CredentialRevision = 1
		}},
		{"psk-id", func(p *WGProvision, _ *string) { p.PSKBinding.SecretID = command(299).ID }},
		{"private-version", func(p *WGProvision, _ *string) { p.PrivateBinding.Version++ }},
		{"used-parent-id", func(_ *WGProvision, id *string) { *id = initial.CommandID }},
		{"used-child-id", func(p *WGProvision, _ *string) { p.CommandID = initial.CommandID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, id := intent, removeID
			tc.edit(&p, &id)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.RekeyTx(ctx, tx, p, id, 1, 1); return err })
			if !errors.Is(err, ErrWGConflict) {
				t.Fatal("invalid rekey metadata accepted", err)
			}
			wgCounts(t, pool, ctx, 1, 2, 1)
			wgOperationCount(t, pool, ctx, 1)
			wgKeyClaimCount(t, pool, ctx, 1)
		})
	}
	wgRekey(t, s, pool, ctx, intent, removeID, active)
	for _, tc := range []struct {
		name string
		edit func(*WGProvision)
	}{
		{"ciphertext", func(p *WGProvision) { p.PrivateEnvelope.Ciphertext[4] ^= 1 }},
		{"nonce", func(p *WGProvision) { p.PSKEnvelope.Nonce[3] ^= 1 }},
		{"child-id", func(p *WGProvision) { p.CommandID = command(273).ID }},
	} {
		t.Run("replay-"+tc.name, func(t *testing.T) {
			changed := intent
			tc.edit(&changed)
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.RekeyTx(ctx, tx, changed, removeID, 1, 1); return err })
			if !errors.Is(err, ErrWGConflict) {
				t.Fatal("rekey input changed behind accepted ID", err)
			}
		})
	}
	for _, collision := range []string{"prepared-key", "prepared-id"} {
		t.Run(collision, func(t *testing.T) {
			other := wgProvision(t, 2)
			if collision == "prepared-key" {
				other.PublicKey = intent.PublicKey
			} else {
				other.CommandID = intent.CommandID
			}
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, other); return err })
			if !errors.Is(err, ErrWGConflict) {
				t.Fatal("provision adopted pending identity", err)
			}
			wgCounts(t, pool, ctx, 1, 4, 2)
			wgOperationCount(t, pool, ctx, 2)
			wgKeyClaimCount(t, pool, ctx, 2)
		})
	}
	t.Run("raw-phase-cannot-release-before-ACK", func(t *testing.T) {
		tx := mustWGTx(t, pool, ctx)
		if _, err := tx.Exec(ctx, "UPDATE wireguard_rekeys SET phase='ensuring' WHERE operation_id=$1", removeID); err != nil {
			t.Fatal(err)
		}
		old, err := wireguard.DecodePeerCommand(active.Command)
		if err != nil {
			t.Fatal(err)
		}
		future, err := preparedWGCommand(wgOperationInput{Kind: "rekey", OperationID: removeID, NodeID: testNode, ResourceID: initial.ResourceID, ExpectedGeneration: 1, ExpectedRevision: 1, Intent: &intent}, old)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = PublishTx(ctx, tx, future); !errors.Is(err, ErrConflict) {
			t.Fatal("generic publisher bypassed missing old remove ACK", err)
		}
	})
}

func TestWGRekeyReservedIDProtectsDeleteDisabledLedger(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	other := wgProvision(t, 2)
	otherPlacement := wgPut(t, s, pool, ctx, other)
	otherPlacement = wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	wgSuspend(t, s, pool, ctx, otherPlacement, command(281).ID)
	disabled := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	intent := wgRekeyIntent(t, active, initial, box, command(282).ID)
	wgRekey(t, s, pool, ctx, intent, command(283).ID, active)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.RemoveVersionTx(ctx, tx, testNode, disabled.ResourceID, intent.CommandID, disabled.Generation, disabled.Revision)
		return err
	})
	if !errors.Is(err, ErrWGConflict) {
		t.Fatal("reserved future command ID stolen by operation-only delete", err)
	}
	got, err := s.Get(ctx, testNode, disabled.ResourceID)
	if err != nil || got.State != "disabled" {
		t.Fatal("failed ID conflict retired unrelated account", err)
	}
	wgKeyClaimCount(t, pool, ctx, 3)
}

func TestWGRekeyConcurrentKeyClaimsAcrossInterfaces(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	otherInterface := wgInterface()
	otherInterface.ID = "cccccccc-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	otherInterface.Pool = netip.MustParsePrefix("10.78.0.0/24")
	otherInterface.ServerAddress = netip.MustParseAddr("10.78.0.1")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, otherInterface) }); err != nil {
		t.Fatal(err)
	}
	other := wgProvision(t, 2)
	other.InterfaceID = otherInterface.ID
	otherActive := wgPut(t, s, pool, ctx, other)
	otherActive = wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	a := wgRekeyIntent(t, active, initial, box, command(291).ID)
	b := wgRekeyIntent(t, otherActive, other, box, command(293).ID)
	b.PublicKey = a.PublicKey
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, request := range []struct {
		p      WGProvision
		remove string
		old    WGPlacement
	}{{a, command(292).ID, active}, {b, command(294).ID, otherActive}} {
		go func(p WGProvision, id string, old WGPlacement) {
			<-start
			results <- pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.RekeyTx(ctx, tx, p, id, old.Generation, old.Revision); return err })
		}(request.p, request.remove, request.old)
	}
	close(start)
	passed, conflicts := 0, 0
	for range 2 {
		err := <-results
		if err == nil {
			passed++
		} else if errors.Is(err, ErrWGConflict) {
			conflicts++
		} else {
			t.Fatal("unexpected key ownership race", err)
		}
	}
	if passed != 1 || conflicts != 1 {
		t.Fatal("new key admitted for two resources", passed, conflicts)
	}
	wgCounts(t, pool, ctx, 2, 6, 3)
	wgOperationCount(t, pool, ctx, 3)
	wgKeyClaimCount(t, pool, ctx, 3)
}

func TestWGRekeyConcurrentProvisionCannotAdoptPreparedKey(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	iface := wgInterface()
	iface.ID = "cccccccc-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	iface.Pool = netip.MustParsePrefix("10.79.0.0/24")
	iface.ServerAddress = netip.MustParseAddr("10.79.0.1")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, iface) }); err != nil {
		t.Fatal(err)
	}
	intent := wgRekeyIntent(t, active, initial, box, command(301).ID)
	other := wgProvision(t, 2)
	other.InterfaceID = iface.ID
	other.PublicKey = intent.PublicKey
	start := make(chan struct{})
	type result struct {
		rekey bool
		err   error
	}
	results := make(chan result, 2)
	go func() {
		<-start
		results <- result{true, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.RekeyTx(ctx, tx, intent, command(302).ID, 1, 1); return err })}
	}()
	go func() {
		<-start
		results <- result{false, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, other); return err })}
	}()
	close(start)
	wins, conflicts := 0, 0
	winnerRekey := false
	for range 2 {
		r := <-results
		if r.err == nil {
			wins++
			winnerRekey = r.rekey
		} else if errors.Is(r.err, ErrWGConflict) {
			conflicts++
		} else {
			t.Fatal("unexpected provision/rekey key race", r.err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatal("key registry race lacked one winner", wins, conflicts)
	}
	placements := 2
	if winnerRekey {
		placements = 1
	}
	wgCounts(t, pool, ctx, placements, 4, 2)
	wgOperationCount(t, pool, ctx, 2)
	wgKeyClaimCount(t, pool, ctx, 2)
}

func TestWGRekeySecretVersionOverflowHasNoWrites(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	initial := wgProvision(t, 1)
	initial.PSKBinding.Version = int64(^uint64(0) >> 1)
	initial.PrivateBinding.Version = initial.PSKBinding.Version
	_, initial.PSKEnvelope = encryptedFixture(t, initial.PSKBinding)
	_, initial.PrivateEnvelope = encryptedFixture(t, initial.PrivateBinding)
	wgPut(t, s, pool, ctx, initial)
	wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	intent := wgProvision(t, 1)
	intent.CommandID = command(311).ID
	intent.Generation = 2
	intent.CredentialRevision = 2
	intent.PublicKey[3] = 7
	intent.PSKBinding.Generation = 2
	intent.PrivateBinding.Generation = 2
	intent.PSKBinding.CredentialRevision = 2
	intent.PrivateBinding.CredentialRevision = 2
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.RekeyTx(ctx, tx, intent, command(312).ID, 1, 1); return err })
	if !errors.Is(err, ErrWGInvalid) {
		t.Fatal("old secret version overflow did not fail before writes", err)
	}
	wgCounts(t, pool, ctx, 1, 2, 1)
	wgKeyClaimCount(t, pool, ctx, 1)
	wgOperationCount(t, pool, ctx, 1)
}

func TestWGRekeyMigrationPreservesPopulatedV2History(t *testing.T) {
	pool, ctx := databaseEmpty(t)
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(name text PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_sync.sql", "0002_accounting.sql", "0003_protocol_secrets.sql", "0004_wireguard.sql", "0005_wireguard_lifecycle.sql", "0006_identity.sql"} {
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations(name,sha256) VALUES($1,$2)", name, fmt.Sprintf("%x", sha256.Sum256(body)))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := NewWireGuardStore(pool)
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, wgInterface()) }); err != nil {
		t.Fatal(err)
	}
	initial := wgProvision(t, 1)
	keys, err := wireguard.GenerateClientKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Clear()
	initial.PublicKey = keys.PublicKey
	box, err := secretbox.New(map[string][32]byte{secretKeyID: {17, 34, 91}}, secretKeyID)
	if err != nil {
		t.Fatal(err)
	}
	initial.PSKEnvelope, err = box.Seal(initial.PSKBinding, keys.PresharedKey)
	if err != nil {
		t.Fatal(err)
	}
	initial.PrivateEnvelope, err = box.Seal(initial.PrivateBinding, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	old := WGPlacement{NodeID: initial.NodeID, ResourceID: initial.ResourceID, InterfaceID: initial.InterfaceID, Generation: 1, Revision: 1, CredentialRevision: 1, PublicKey: initial.PublicKey, AddressIPv4: netip.MustParsePrefix("10.77.0.2/32"), PSKRef: wireguard.SecretRef{ID: initial.PSKBinding.SecretID, Version: 1}, PrivateRef: wireguard.SecretRef{ID: initial.PrivateBinding.SecretID, Version: 1}, State: "active"}
	old.Command, err = wgCommand(old, initial.CommandID, "ensure")
	if err != nil {
		t.Fatal(err)
	}

	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := s.secrets.PutTx(ctx, tx, initial.PSKBinding, initial.PSKEnvelope); err != nil {
			return err
		}
		if err := s.secrets.PutTx(ctx, tx, initial.PrivateBinding, initial.PrivateEnvelope); err != nil {
			return err
		}
		if _, err := PublishTx(ctx, tx, old.Command); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO wireguard_placements(node_id,resource_id,interface_id,generation,revision,credential_revision,public_key,address_ipv4,psk_secret_id,psk_version,private_secret_id,private_version,state,provision_command_id,command_id) VALUES($1,$2,$3,1,1,1,$4,$5,$6,1,$7,1,'active',$8,$8)`, old.NodeID, old.ResourceID, old.InterfaceID, old.PublicKey[:], old.AddressIPv4.String(), old.PSKRef.ID, old.PrivateRef.ID, old.Command.ID); err != nil {
			return err
		}
		return s.recordWGOperation(ctx, tx, wgProvisionOperation(initial), initial.CommandID)
	}); err != nil {
		t.Fatal("old v2 fixture failed", err)
	}
	var oldToken string
	var oldDigest []byte
	if err := pool.QueryRow(ctx, `UPDATE sync_commands SET state='leased',lease_token=gen_random_uuid(),lease_until=clock_timestamp()+interval '1 minute',attempts=1 WHERE id=$1 AND state='queued' RETURNING lease_token::text,digest`, old.Command.ID).Scan(&oldToken, &oldDigest); err != nil {
		t.Fatal(err)
	}
	if err := NewQueue(pool).Acknowledge(ctx, testNode, old.Command.ID, oldToken, oldDigest); err != nil {
		t.Fatal(err)
	}
	delivery := Delivery{Command: old.Command, Digest: append([]byte(nil), oldDigest...), LeaseToken: oldToken, Attempts: 1}
	var beforeInput, afterInput string
	var beforeDigest, afterDigest []byte
	if err := pool.QueryRow(ctx, "SELECT input_json::text,input_digest FROM wireguard_operations WHERE id=$1", initial.CommandID).Scan(&beforeInput, &beforeDigest); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT input_json::text,input_digest FROM wireguard_operations WHERE id=$1", initial.CommandID).Scan(&afterInput, &afterDigest); err != nil || beforeInput != afterInput || !bytes.Equal(beforeDigest, afterDigest) {
		t.Fatal("migration rewrote existing v2 request history", err)
	}
	wgKeyClaimCount(t, pool, ctx, 1)
	intent := wgRekeyIntent(t, old, initial, box, command(321).ID)
	wgRekey(t, s, pool, ctx, intent, command(322).ID, old)
	wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	current := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	if current.State != "active" || current.PublicKey == old.PublicKey {
		t.Fatal("upgraded data did not rekey")
	}
	if replay := wgPut(t, s, pool, ctx, initial); replay.PublicKey != current.PublicKey || replay.Generation != 2 {
		t.Fatal("v2 history was invalidated by new key")
	}
	if replay := wgComplete(t, s, pool, ctx, delivery); replay.PublicKey != current.PublicKey {
		t.Fatal("old v2 ACK changed new identity")
	}
}

func TestWGRekeySQLRejectsGhostForeignAndRetiredOwnership(t *testing.T) {
	s, pool, ctx, initial, box, active := wgLifecycleSetup(t)
	t.Run("ghost-new-key-claim", func(t *testing.T) {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "INSERT INTO wireguard_key_claims(node_id,public_key,resource_id) VALUES($1,$2,$3)", testNode, []byte(strings.Repeat("x", 32)), initial.ResourceID)
			return err
		})
		if err == nil {
			t.Fatal("key registry admitted an unprepared ghost key")
		}
		wgKeyClaimCount(t, pool, ctx, 1)
	})
	t.Run("foreign-owner-update", func(t *testing.T) {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE wireguard_key_claims SET resource_id=$1", command(333).ResourceID)
			return err
		})
		if err == nil {
			t.Fatal("key owner silently adopted")
		}
	})
	intent := wgRekeyIntent(t, active, initial, box, command(331).ID)
	removeID := command(332).ID
	wgRekey(t, s, pool, ctx, intent, removeID, active)
	for _, set := range []string{"ensure_digest=decode(repeat('01',32),'hex')", "new_public_key=decode(repeat('01',32),'hex')", "phase='active'"} {
		t.Run("immutable-"+set[:5], func(t *testing.T) {
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, "UPDATE wireguard_rekeys SET "+set+" WHERE operation_id=$1", removeID)
				return err
			})
			if err == nil {
				t.Fatal("immutable prepared rekey changed")
			}
		})
	}
	wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	current := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.RemoveVersionTx(ctx, tx, testNode, current.ResourceID, command(334).ID, current.Generation, current.Revision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	wgKeyClaimCount(t, pool, ctx, 0)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE wireguard_placements SET state='active',generation=1,revision=1,command_id=provision_command_id,public_key=$1", initial.PublicKey[:])
		return err
	})
	if err == nil {
		t.Fatal("retired resource was resurrected by raw SQL")
	}
}

func wgDriveDead(t *testing.T, pool *pgxpool.Pool, ctx context.Context, id string) {
	t.Helper()
	q := NewQueue(pool)
	for range 12 {
		items, err := q.Claim(ctx, testNode, 1, time.Minute)
		if err != nil || len(items) != 1 || items[0].ID != id {
			t.Fatal("claim did not return the command under test", len(items), err)
		}
		if err = q.Fail(ctx, testNode, items[0].ID, items[0].LeaseToken, "wg_dispatch_transport", time.Second); err != nil {
			t.Fatal(err)
		}
		var state string
		var attempts int
		if err = pool.QueryRow(ctx, `SELECT state,attempts FROM sync_commands WHERE id=$1`, id).Scan(&state, &attempts); err != nil {
			t.Fatal(err)
		}
		if state == "dead" {
			if attempts != 10 {
				t.Fatal("command died before its tenth attempt", attempts)
			}
			return
		}
		if _, err = pool.Exec(ctx, `UPDATE sync_commands SET available_at=clock_timestamp() WHERE id=$1 AND state='queued'`, id); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("command never died")
}

func TestDeadRemoveIsRetriedWithoutReleasingTheAddressEarly(t *testing.T) {
	s, pool, ctx := wgDatabase(t)
	pendingEnsure := wgPut(t, s, pool, ctx, wgProvision(t, 7))
	wgDriveDead(t, pool, ctx, pendingEnsure.Command.ID)
	if _, err := pool.Exec(ctx, `UPDATE sync_commands SET state='queued',finished_at=NULL,recovery_attempt=attempts+1 WHERE id=$1`, pendingEnsure.Command.ID); err == nil {
		t.Fatal("a dead ensure was granted another delivery")
	}
	var ensureState string
	if err := pool.QueryRow(ctx, `SELECT state FROM sync_commands WHERE id=$1`, pendingEnsure.Command.ID).Scan(&ensureState); err != nil || ensureState != "dead" {
		t.Fatal("dead ensure changed", ensureState, err)
	}
	narrow := wgInterface()
	narrow.ID = "cccccccc-2222-4222-8222-222222222222"
	narrow.Pool = netip.MustParsePrefix("10.77.1.0/30")
	narrow.ServerAddress = netip.MustParseAddr("10.77.1.1")
	narrow.PublicKey = [32]byte{19, 4}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.RegisterInterfaceTx(ctx, tx, narrow) }); err != nil {
		t.Fatal(err)
	}
	first := wgProvision(t, 8)
	first.InterfaceID = narrow.ID
	created := wgPut(t, s, pool, ctx, first)
	active := wgComplete(t, s, pool, ctx, wgClaimOne(t, pool, ctx, testNode))
	if active.State != "active" || active.ResourceID != created.ResourceID {
		t.Fatal("narrow peer did not become active")
	}
	removing := wgRemove(t, s, pool, ctx, active, command(81).ID)
	if removing.State != "removing" {
		t.Fatal("delete did not keep the address while removal is unfinished")
	}
	wgDriveDead(t, pool, ctx, removing.Command.ID)
	blocked := wgProvision(t, 9)
	blocked.InterfaceID = narrow.ID
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, blocked); return err })
	if !errors.Is(err, ErrWGExhausted) {
		t.Fatal("a dead removal released its address", err)
	}
	if n, err := NewQueue(pool).RequeueStuck(ctx, testNode, time.Hour); err != nil || n != 0 {
		t.Fatal("a fresh failure was retried immediately", n, err)
	}
	n, err := NewQueue(pool).RequeueStuck(ctx, testNode, 0)
	if err != nil || n != 1 {
		t.Fatal("stuck removal was not retried", n, err)
	}
	if n, err = NewQueue(pool).RequeueStuck(ctx, testNode, 0); err != nil || n != 0 {
		t.Fatal("queued removal was granted twice", n, err)
	}
	if err = pool.QueryRow(ctx, `SELECT state FROM sync_commands WHERE id=$1`, pendingEnsure.Command.ID).Scan(&ensureState); err != nil || ensureState != "dead" {
		t.Fatal("retrying a removal revived a dead ensure", ensureState, err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := s.ProvisionTx(ctx, tx, blocked); return err })
	if !errors.Is(err, ErrWGExhausted) {
		t.Fatal("retrying a removal released its address before acknowledgement", err)
	}
	claimed := wgClaimOne(t, pool, ctx, testNode)
	if !claimed.RecoveryProofRequired || claimed.Operation != "remove" || claimed.ID != removing.Command.ID {
		t.Fatal("retried removal was not claimed as a removal", claimed.Operation, claimed.RecoveryProofRequired)
	}
	retired := wgComplete(t, s, pool, ctx, claimed)
	if retired.State != "retired" || retired.ResourceID != created.ResourceID {
		t.Fatal("retried removal was not acknowledged")
	}
	reused := wgPut(t, s, pool, ctx, blocked)
	if reused.AddressIPv4 != created.AddressIPv4 {
		t.Fatal("acknowledged removal did not return the address")
	}
}
