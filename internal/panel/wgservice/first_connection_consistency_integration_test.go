package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"github.com/jackc/pgx/v5"
)

func TestFirstConnectionPGPanelAndNodeKeepOneDeadline(t *testing.T) {
	f := managedPG(t)
	in := managedFiniteInput()
	in.Policy.ExpiryType = "first_connection"
	in.Policy.ExpiryDays = projectionPtr(int64(2))
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols) VALUES (2, '127.0.0.1', 22, 'test', 'active', '{wireguard}')`); err != nil {
		t.Fatalf("test node fixture: %v", err)
	}
	in.NodeIDs = []int64{1, 2}
	a := f.create(t, in).Account
	peer := f.peer(t, a, wgServicePGNodeOne)
	fact := projectionPGFirstFact(t, f, a, peer)
	fact.ObservedUnix = time.Now().Add(-time.Minute).Unix()
	managedCounter(t, f, a, fact.Lifetime, fact.Sample.Sequence, fact.Sample.UploadBytes, fact.Sample.DownloadBytes)
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		_, err := f.wg.RecordFirstUseBatchTx(f.ctx, tx, fact.NodeID, []wgpolicy.FirstUseEvidence{fact})
		return err
	}); err != nil {
		t.Fatalf("panel first connection was not recorded: %v", err)
	}
	want := fact.ObservedUnix + 2*86400
	assertDeadline := func(stage string) {
		t.Helper()
		projection := projectionPGRead(t, f, a)
		if projection == nil || projection.EffectiveExpiresAt == nil {
			t.Fatalf("%s: no projected first-connection deadline", stage)
		}
		var actual int64
		if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			account, err := f.users.GetTx(f.ctx, tx, a.ID)
			if err != nil {
				return err
			}
			view, err := f.service.accessResult(f.ctx, tx, account.ResourceID, account.Policy)
			actual = view.Expiry
			return err
		}); err != nil {
			t.Fatalf("%s: enforcement read: %v", stage, err)
		}
		shown := projection.EffectiveExpiresAt.Unix()
		if shown != want || actual != want {
			t.Errorf("%s: projected=%d enforced=%d; first connection deadline=%d", stage, shown, actual, want)
		}
	}
	assertDeadline("panel first connection")
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_live_sessions(node_id,protocol,session_id,username,connected_at,resource_id) VALUES (2,'wireguard','qa-first-connect',$1,clock_timestamp(),$2)`, a.Username, a.ResourceID); err != nil {
		t.Fatalf("test node session fixture: %v", err)
	}
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		policy := a.Policy
		return f.service.noteNodeFirst(f.ctx, tx, 2, a.ID, a.Username, &policy)
	}); err != nil {
		t.Fatalf("node first connection was not recorded: %v", err)
	}
	assertDeadline("later node connection")
}
