package journal

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func policyTargetsFixture(t *testing.T) (*Store, wireguard.DecodedCommand, CounterBinding) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	header := peerCommand(t)
	v1, e := wireguard.DecodePeerCommand(header)
	if e != nil {
		t.Fatal("synthetic peer shape unavailable")
	}
	header.Payload = nil
	b := CounterBinding{Lifetime: header.ID, NodeID: testNode, UserID: otherNode, ResourceID: header.ResourceID, Generation: header.Generation, Protocol: "wireguard"}
	p, e := wgpolicy.New(wgpolicy.Spec{Version: 1, UserID: b.UserID, NodeID: b.NodeID, ResourceID: b.ResourceID, Generation: b.Generation, Revision: 1, Lifetime: b.Lifetime, MeterEpoch: policyEpoch, ConnectionMode: "strict", ExpiryMode: "first_connection", FirstObservedDays: 1})
	if e != nil {
		t.Fatal("synthetic policy unavailable")
	}
	d, e := wireguard.NewPeerCommandV2(header, v1.Peer, "peer", p)
	if e != nil {
		t.Fatal("real v2 policy command unavailable")
	}
	requirePeerReserved(t, s, d.Envelope)
	ctx := context.Background()
	if e := s.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}); e != nil {
		t.Fatal("explicit synthetic baseline unavailable")
	}
	if e := s.BindCounterCommand(ctx, d.Envelope, peerIdentity, b); e != nil {
		t.Fatal("original command lifetime association unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, d.Envelope, peerIdentity, b, d.Policy); e != nil {
		t.Fatal("actual durable policy registration unavailable")
	}

	requirePeerComplete(t, s, d.Envelope)
	if e := s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 120, DownloadBytes: 230}}, 1000); e != nil {
		t.Fatal("actual observed floor unavailable")
	}
	return s, d, b
}

func requirePolicyTarget(t *testing.T, s *Store, d wireguard.DecodedCommand, b CounterBinding) PolicyTarget {
	t.Helper()
	v, e := s.PolicyTargets(context.Background(), d.Peer.InterfaceID)
	if e != nil || len(v) != 1 {
		t.Fatal("exact current applied policy unavailable")
	}
	x := v[0]
	if x.Binding != b || x.PublicKey != d.Peer.PublicKey || x.AddressIPv4 != d.Peer.AddressIPv4 || x.InterfaceIdentity != peerIdentity || x.Policy.CommandID != d.Envelope.ID || x.Policy.CommandDigest != d.Digest || x.Policy.Snapshot.Digest() != d.Policy.Digest() || x.Policy.FirstObservedUnix != 1000 || x.Policy.EffectiveDeadlineUnix != 87400 || x.ObservedTotal.NodeID != b.NodeID || x.ObservedTotal.UserID != b.UserID || x.ObservedTotal.MeterEpoch != policyEpoch || x.ObservedTotal.UploadBytes != 20 || x.ObservedTotal.DownloadBytes != 30 {
		t.Fatal("snapshot lost exact ownership, applied policy or cumulative observed floor")
	}
	return x
}

func TestPolicyTargetsActualV2JoinReadOnlyAndReopen(t *testing.T) {
	s, d, b := policyTargetsFixture(t)
	var changes, after int64
	if s.db.QueryRow(`SELECT total_changes()`).Scan(&changes) != nil {
		t.Fatal("actual change counter unavailable")
	}
	v := requirePolicyTarget(t, s, d, b)
	if s.db.QueryRow(`SELECT total_changes()`).Scan(&after) != nil || changes != after {
		t.Fatal("read snapshot wrote or credited native baseline")
	}
	copySpec := v.Policy.Snapshot.Spec()
	copySpec.FirstObservedDays = 3650
	requirePolicyTarget(t, s, d, b)
	var path string
	if s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path) != nil || s.Close() != nil {
		t.Fatal("actual store close unavailable")
	}
	s = openTest(t, filepath.Dir(path))
	if got := requirePolicyTarget(t, s, d, b); !reflect.DeepEqual(got, v) {
		t.Fatal("journal reopen changed target metadata")
	}
}

func TestPolicyTargetsPendingLatestPolicyAndRemoveAreRetryable(t *testing.T) {
	s, d, b := policyTargetsFixture(t)
	ctx := context.Background()
	spec := d.Policy.Spec()
	spec.Revision = 2
	spec.KnownSpentUpload, spec.KnownSpentDownload = 20, 30
	p, e := wgpolicy.New(spec)
	if e != nil {
		t.Fatal("second policy unavailable")
	}
	header := d.Envelope
	header.Payload, header.ID, header.Revision = nil, "81818181-8181-4181-8181-818181818181", 2
	next, e := wireguard.NewPeerCommandV2(header, d.Peer, "policy", p)
	if e != nil {
		t.Fatal("second actual v2 command unavailable")
	}
	requirePeerReserved(t, s, next.Envelope)
	if e := s.BindCounterCommand(ctx, next.Envelope, peerIdentity, b); e != nil {
		t.Fatal("second counter command unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, next.Envelope, peerIdentity, b, p); e != nil {
		t.Fatal("second desired policy unavailable")
	}
	if v, e := s.PolicyTargets(ctx, d.Peer.InterfaceID); e != nil || len(v) != 0 {
		t.Fatal("pending update kept its old policy admitted or closed the interface")
	}
	requirePeerComplete(t, s, next.Envelope)
	requirePolicyTarget(t, s, next, b)
	header.Payload, header.ID, header.Revision, header.Operation = nil, "91919191-9191-4191-8191-919191919191", 3, "remove"
	peer := d.Peer
	peer.PresharedKeyRef = nil
	remove, e := wireguard.NewPeerCommandV2(header, peer, "peer", p)
	if e != nil {
		t.Fatal("actual remove command unavailable")
	}
	requirePeerReserved(t, s, remove.Envelope)
	if e := s.BindCounterCommand(ctx, remove.Envelope, peerIdentity, b); e != nil {
		t.Fatal("remove lifetime unavailable")
	}
	if v, e := s.PolicyTargets(ctx, d.Peer.InterfaceID); e != nil || len(v) != 0 {
		t.Fatal("pending removal kept its old policy admitted or closed the interface")
	}
	requirePeerComplete(t, s, remove.Envelope)
	if v, e := s.PolicyTargets(ctx, d.Peer.InterfaceID); e != nil || len(v) != 0 {
		t.Fatal("retired target retained in current inventory")
	}
}

func TestPolicyTargetsMissingV1PolicyExplicitAndInactiveOmitted(t *testing.T) {
	t.Run("active-v1-missing", func(t *testing.T) {
		s, iface, _, _ := counterTargetFixture(t)
		if v, e := s.PolicyTargets(context.Background(), iface); e != nil || len(v) != 0 {
			t.Fatal("a peer without policy was admitted or closed the interface")
		}
	})
	for _, state := range []string{"reserved", "retired", "other-interface"} {
		t.Run(state, func(t *testing.T) {
			s, d, _ := policyTargetsFixture(t)
			iface := d.Peer.InterfaceID
			if state == "other-interface" {
				iface = "99999999-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			} else if _, e := s.db.Exec(`UPDATE peer_bindings SET state=?`, state); e != nil {
				t.Fatal("private inactive state unavailable")
			}
			if state == "reserved" {
				if v, e := s.PolicyTargets(context.Background(), iface); e != nil || len(v) != 0 {
					t.Fatal("completed ownership relabeled reserved was admitted or closed the interface")
				}
				return
			}
			if v, e := s.PolicyTargets(context.Background(), iface); e != nil || len(v) != 0 {
				t.Fatal("inactive/cross-interface target selected")
			}
		})
	}
}

func TestPolicyTargetsReservedPendingIsRetryable(t *testing.T) {
	_, d, b := policyTargetsFixture(t)
	for _, mode := range []string{"before-policy", "after-policy"} {
		t.Run(mode, func(t *testing.T) {
			s := openTest(t, privateTempDir(t))
			ctx := context.Background()
			requirePeerReserved(t, s, d.Envelope)
			if mode == "after-policy" {
				if s.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}) != nil || s.BindCounterCommand(ctx, d.Envelope, peerIdentity, b) != nil {
					t.Fatal("pending exact counter registration unavailable")
				}
				if _, e := s.RegisterPolicy(ctx, d.Envelope, peerIdentity, b, d.Policy); e != nil {
					t.Fatal("pending exact policy registration unavailable")
				}
			}
			if v, e := s.PolicyTargets(ctx, d.Peer.InterfaceID); e != nil || len(v) != 0 {
				t.Fatal("reserved pending owner was admitted or closed the interface")
			}
			var state string
			var completed any
			if s.db.QueryRow(`SELECT state,completed_at FROM inbox WHERE command_id=?`, d.Envelope.ID).Scan(&state, &completed) != nil || state != "pending" || completed != nil {
				t.Fatal("pending snapshot fabricated a completion receipt")
			}
		})
	}
}

func TestPolicyTargetsAssociationsAndCorruptionFailClosed(t *testing.T) {
	cases := []struct {
		name, sql string
		want      error
	}{

		{"missing-policy", `PRAGMA foreign_keys=OFF;DROP TRIGGER policy_command_no_delete;DELETE FROM wireguard_policy_commands`, ErrPolicyMissing},
		{"wrong-policy-digest", `DROP TRIGGER policy_command_immutable;UPDATE wireguard_policy_commands SET policy_digest=zeroblob(32)`, ErrConflict},
		{"noncanonical-policy", `DROP TRIGGER policy_command_immutable;UPDATE wireguard_policy_commands SET canonical_policy=CAST(' '||CAST(canonical_policy AS TEXT) AS BLOB)`, ErrConflict},
		{"policy-command-digest", `DROP TRIGGER policy_command_immutable;UPDATE wireguard_policy_commands SET command_digest=zeroblob(32)`, ErrConflict},
		{"policy-interface-stamp", `DROP TRIGGER policy_command_immutable;UPDATE wireguard_policy_commands SET interface_identity=zeroblob(32)`, ErrConflict},
		{"highwater-digest", `UPDATE resource_highwater SET digest=zeroblob(32)`, ErrConflict},
		{"highwater-revision", `UPDATE resource_highwater SET revision=2`, ErrConflict},
		{"inbox-digest", `UPDATE inbox SET digest=zeroblob(32)`, ErrConflict},
		{"inbox-superseded", `UPDATE inbox SET state='superseded',completed_at=NULL`, ErrConflict},
		{"peer-command-missing", `DELETE FROM peer_command_bindings`, ErrConflict},
		{"counter-command-missing", `DELETE FROM counter_command_bindings`, ErrConflict},
		{"meter-epoch", `PRAGMA foreign_keys=OFF;DROP TRIGGER policy_meter_immutable;UPDATE policy_user_meters SET meter_epoch='71717171-7171-4171-8171-717171717171'`, ErrConflict},
		{"meter-first", `DROP TRIGGER policy_meter_immutable;DROP TRIGGER first_use_meter_update;UPDATE policy_user_meters SET first_observed=253402300799`, ErrConflict},
		{"observed-floor-regression", `UPDATE observed_user_totals SET upload_bytes=19`, ErrConflict},
		{"counter-terminal", `UPDATE counter_spool SET latest_terminal=1`, ErrCounterMissing},
		{"counter-user", `UPDATE counter_spool SET user_id='71717171-7171-4171-8171-717171717171'`, ErrConflict},
		{"peer-key-zero", `UPDATE peer_bindings SET public_key=zeroblob(32)`, ErrConflict},
		{"peer-stamp-zero", `UPDATE peer_bindings SET interface_identity=zeroblob(32)`, ErrConflict},
		{"peer-noncanonical-address", `UPDATE peer_bindings SET address_ipv4='10.33.0.2/24'`, ErrConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, d, _ := policyTargetsFixture(t)
			if _, e := s.db.Exec(tc.sql); e != nil {
				t.Fatal("private corruption fixture unavailable")
			}
			if v, e := s.PolicyTargets(context.Background(), d.Peer.InterfaceID); e != nil || len(v) != 0 {
				t.Fatal("bad policy association became a current target or closed the interface")
			}
		})
	}
}

func TestPolicyTargetsValidateCancellationStorageAndClosed(t *testing.T) {
	s, d, _ := policyTargetsFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		store *Store
		ctx   context.Context
		iface string
		want  error
	}{
		{nil, context.Background(), d.Peer.InterfaceID, accounting.ErrInvalid},
		{s, nil, d.Peer.InterfaceID, accounting.ErrInvalid},
		{s, context.Background(), "not-an-id", accounting.ErrInvalid},
		{s, ctx, d.Peer.InterfaceID, context.Canceled},
	} {
		if v, e := c.store.PolicyTargets(c.ctx, c.iface); v != nil || !errors.Is(e, c.want) {
			t.Fatal("invalid query escaped error boundary")
		}
	}
	if _, e := s.db.Exec(`ALTER TABLE wireguard_policy_commands RENAME TO synthetic_policy_unavailable`); e != nil {
		t.Fatal("private storage fault unavailable")
	}
	if v, e := s.PolicyTargets(context.Background(), d.Peer.InterfaceID); v != nil || !errors.Is(e, ErrPolicyStorage) {
		t.Fatal("storage failure leaked driver details or zero targets")
	}
	if s.Close() != nil {
		t.Fatal("store close failed")
	}
	if v, e := s.PolicyTargets(context.Background(), d.Peer.InterfaceID); v != nil || !errors.Is(e, ErrClosed) {
		t.Fatal("closed store admitted")
	}
}

func TestPolicyTargetsSharedUserUsesOneCumulativeObservedFloor(t *testing.T) {
	s, first, _ := policyTargetsFixture(t)
	header := first.Envelope
	header.Payload, header.ID, header.ResourceID = nil, "81818181-8181-4181-8181-818181818181", "91919191-9191-4191-8191-919191919191"
	spec := first.Policy.Spec()
	spec.ResourceID, spec.Lifetime = header.ResourceID, header.ID
	p, e := wgpolicy.New(spec)
	if e != nil {
		t.Fatal("second placement policy unavailable")
	}
	peer := first.Peer
	peer.PublicKey, peer.AddressIPv4 = [32]byte{23, 68}, netip.MustParsePrefix("10.33.0.3/32")
	d, e := wireguard.NewPeerCommandV2(header, peer, "peer", p)
	if e != nil {
		t.Fatal("second v2 command unavailable")
	}
	b := CounterBinding{Lifetime: spec.Lifetime, NodeID: spec.NodeID, UserID: spec.UserID, ResourceID: spec.ResourceID, Generation: spec.Generation, Protocol: "wireguard"}
	ctx := context.Background()
	requirePeerReserved(t, s, d.Envelope)
	if s.RegisterCounter(ctx, b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}) != nil || s.BindCounterCommand(ctx, d.Envelope, peerIdentity, b) != nil {
		t.Fatal("second explicit counter lifetime unavailable")
	}
	if _, e := s.RegisterPolicy(ctx, d.Envelope, peerIdentity, b, p); e != nil {
		t.Fatal("second current policy unavailable")
	}
	requirePeerComplete(t, s, d.Envelope)
	if s.RecordCounterBatchObserved(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 5, DownloadBytes: 7}}, 1001) != nil {
		t.Fatal("second observed delta unavailable")
	}
	v, e := s.PolicyTargets(ctx, d.Peer.InterfaceID)
	if e != nil || len(v) != 2 || v[0].Binding.ResourceID == v[1].Binding.ResourceID || v[0].Binding.Lifetime == v[1].Binding.Lifetime {
		t.Fatal("joined snapshot lost independent current placements")
	}
	for _, target := range v {
		if target.ObservedTotal.UploadBytes != 25 || target.ObservedTotal.DownloadBytes != 37 || target.Policy.FirstObservedUnix != 1000 || target.Policy.EffectiveDeadlineUnix != 87400 {
			t.Fatal("user floor duplicated, fragmented by placement or reset by new lifetime")
		}
	}
}

func TestPolicyTargetsAmbiguousLiveLifetimeReturnsNoPartialInventory(t *testing.T) {
	s, d, b := policyTargetsFixture(t)
	if _, e := s.db.Exec(`DROP INDEX counter_spool_live_resource`); e != nil {
		t.Fatal("private missing invariant fixture unavailable")
	}
	b.Lifetime = "81818181-8181-4181-8181-818181818181"
	if e := s.RegisterCounter(context.Background(), b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1}); e != nil {
		t.Fatal("private ambiguous live lifetime unavailable")
	}
	if v, e := s.PolicyTargets(context.Background(), d.Peer.InterfaceID); e != nil || len(v) != 0 {
		t.Fatal("ambiguous live epochs admitted the peer or closed the interface")
	}
}
