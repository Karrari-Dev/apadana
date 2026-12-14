package journal

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/protocols/wireguard"
)

func counterTargetFixture(t *testing.T) (*Store, string, CounterBinding, accounting.Sample) {
	t.Helper()
	s := openTest(t, privateTempDir(t))
	c := peerCommand(t)
	requirePeerReserved(t, s, c)
	requirePeerComplete(t, s, c)
	d, err := wireguard.DecodePeerCommand(c)
	if err != nil {
		t.Fatal("decode fixture peer")
	}
	b := CounterBinding{Lifetime: testLifetime, NodeID: testNode, UserID: otherNode, ResourceID: c.ResourceID, Generation: c.Generation, Protocol: "wireguard"}
	base := accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}
	if err := s.RegisterCounter(context.Background(), b, base); err != nil {
		t.Fatal("register fixture lifetime")
	}
	return s, d.Peer.InterfaceID, b, base
}

func TestCounterTargetsJoinAndReopen(t *testing.T) {
	s, iface, b, _ := counterTargetFixture(t)
	ctx := context.Background()
	targets, err := s.CounterTargets(ctx, iface)
	if err != nil || len(targets) != 1 || targets[0].Binding != b || targets[0].InterfaceIdentity != peerIdentity || targets[0].PublicKey != ([32]byte{23, 67}) {
		t.Fatal("wrong registered ownership target")
	}
	var path string
	if err := s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path); err != nil {
		t.Fatal("journal path")
	}
	if err := s.Close(); err != nil {
		t.Fatal("close")
	}
	s = openTest(t, filepath.Dir(path))
	again, err := s.CounterTargets(ctx, iface)
	if err != nil || len(again) != 1 || again[0] != targets[0] {
		t.Fatal("reopen lost target binding")
	}
}

func TestCounterTargetsMissingTerminalAndNewEpoch(t *testing.T) {
	t.Run("missing_registration", func(t *testing.T) {
		s := openTest(t, privateTempDir(t))
		c := peerCommand(t)
		requirePeerReserved(t, s, c)
		requirePeerComplete(t, s, c)
		d, _ := wireguard.DecodePeerCommand(c)
		if targets, err := s.CounterTargets(context.Background(), d.Peer.InterfaceID); targets != nil || !errors.Is(err, ErrCounterMissing) {
			t.Fatal("unregistered owned peer silently accepted")
		}
	})
	t.Run("terminal_only_inconsistent", func(t *testing.T) {
		s, iface, b, base := counterTargetFixture(t)
		if err := s.RecordCounterBatch(context.Background(), []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: base.UploadBytes, DownloadBytes: base.DownloadBytes, Terminal: true}}); err != nil {
			t.Fatal("terminal fixture")
		}
		if targets, err := s.CounterTargets(context.Background(), iface); targets != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("active peer terminal counter accepted")
		}
	})
	t.Run("explicit_new_epoch_ignores_old_tombstone", func(t *testing.T) {
		s, iface, b, base := counterTargetFixture(t)
		ctx := context.Background()
		if err := s.RecordCounterBatch(ctx, []CounterPoint{{Lifetime: b.Lifetime, UploadBytes: 100, DownloadBytes: 200, Terminal: true}}); err != nil {
			t.Fatal("close old epoch")
		}
		b.Lifetime = "77777777-7777-4777-8777-777777777777"
		base.Lifetime = b.Lifetime
		if err := s.RegisterCounter(ctx, b, base); err != nil {
			t.Fatal("explicit new epoch")
		}
		targets, err := s.CounterTargets(ctx, iface)
		if err != nil || len(targets) != 1 || targets[0].Binding != b {
			t.Fatal("new current epoch ambiguous")
		}
	})
}

func TestCounterTargetsExcludesReservedRetiredAndOtherInterface(t *testing.T) {
	for _, state := range []string{"reserved", "retired"} {
		t.Run(state, func(t *testing.T) {
			s, iface, _, _ := counterTargetFixture(t)
			if _, err := s.db.Exec(`UPDATE peer_bindings SET state=?`, state); err != nil {
				t.Fatal("change synthetic state")
			}
			targets, err := s.CounterTargets(context.Background(), iface)
			if err != nil || len(targets) != 0 {
				t.Fatal("inactive peer selected")
			}
		})
	}
	t.Run("other_interface", func(t *testing.T) {
		s, _, _, _ := counterTargetFixture(t)
		targets, err := s.CounterTargets(context.Background(), "99999999-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
		if err != nil || len(targets) != 0 {
			t.Fatal("cross-interface target selected")
		}
	})
}

func TestCounterTargetsCorruptionAndValidationFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		value     any
	}{
		{"zero_key", `UPDATE peer_bindings SET public_key=?`, make([]byte, 32)},
		{"zero_stamp", `UPDATE peer_bindings SET interface_identity=?`, make([]byte, 32)},
		{"invalid_user", `UPDATE counter_spool SET user_id=?`, "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, iface, _, _ := counterTargetFixture(t)
			if _, err := s.db.Exec(tc.sql, tc.value); err != nil {
				t.Fatal("synthetic corruption")
			}
			if targets, err := s.CounterTargets(context.Background(), iface); targets != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("invalid metadata selected")
			}
		})
	}
	t.Run("duplicate_current_without_index", func(t *testing.T) {
		s, iface, b, _ := counterTargetFixture(t)
		if _, err := s.db.Exec(`DROP INDEX counter_spool_live_resource`); err != nil {
			t.Fatal("remove synthetic invariant")
		}
		b.Lifetime = "77777777-7777-4777-8777-777777777777"
		if err := s.RegisterCounter(context.Background(), b, accounting.Sample{Lifetime: b.Lifetime, Sequence: 1, UploadBytes: 100, DownloadBytes: 200}); err != nil {
			t.Fatal("insert ambiguous fixture")
		}
		if targets, err := s.CounterTargets(context.Background(), iface); targets != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("ambiguous current target selected")
		}
	})
	t.Run("validation_cancel_closed", func(t *testing.T) {
		s, iface, _, _ := counterTargetFixture(t)
		var absent *Store
		if _, err := absent.CounterTargets(context.Background(), iface); !errors.Is(err, accounting.ErrInvalid) {
			t.Fatal("nil store")
		}
		if _, err := s.CounterTargets(nil, iface); !errors.Is(err, accounting.ErrInvalid) {
			t.Fatal("nil context")
		}
		if _, err := s.CounterTargets(context.Background(), "invalid"); !errors.Is(err, accounting.ErrInvalid) {
			t.Fatal("invalid interface")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := s.CounterTargets(ctx, iface); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled context")
		}
		if err := s.Close(); err != nil {
			t.Fatal("close")
		}
		if _, err := s.CounterTargets(context.Background(), iface); !errors.Is(err, ErrClosed) {
			t.Fatal("closed store")
		}
	})
}

func TestCounterTargetsCapacityBound(t *testing.T) {
	s, iface, _, _ := counterTargetFixture(t)

	_, err := s.db.Exec(`WITH RECURSIVE n(value) AS (SELECT 0 UNION ALL SELECT value+1 FROM n WHERE value<65534)
 INSERT INTO peer_bindings(resource_id,generation,interface_id,interface_identity,public_key,address_ipv4,credential_revision,state)
 SELECT printf('10000000-1111-4111-8111-%012d',value),1,?,?,CAST(printf('%032x',value+1) AS BLOB),printf('10.41.%d.%d/32',value/256,value%256),1,'active' FROM n`, iface, peerIdentity[:])
	if err != nil {
		t.Fatal("synthetic capacity peers")
	}
	_, err = s.db.Exec(`INSERT INTO counter_spool(lifetime,user_id,resource_id,generation,protocol,baseline_up,baseline_down,latest_sequence,latest_up,latest_down,latest_terminal,ack_sequence,ack_up,ack_down,ack_terminal,ready_order)
 SELECT resource_id,?,resource_id,1,'wireguard',100,200,1,100,200,0,1,100,200,0,0 FROM peer_bindings WHERE resource_id LIKE '10000000-%'`, otherNode)
	if err != nil {
		t.Fatal("synthetic capacity counters")
	}
	if targets, err := s.CounterTargets(context.Background(), iface); targets != nil || !errors.Is(err, ErrConflict) {
		t.Fatal("oversized joined target inventory was truncated")
	}
}
