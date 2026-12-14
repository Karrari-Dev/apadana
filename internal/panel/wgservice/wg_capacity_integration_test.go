package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/users"
)

func TestManagedPGWireGuardSeatUsesEditedGlobalCap(t *testing.T) {
	f := managedPG(t)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_locations(id,node_id,name,is_main) VALUES
 (3,'88888888-8888-4888-8888-888888888888','Additional third',false);
 INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols) VALUES
 (2,'edge-one.example.test',22,'test','active','{wireguard}'),
 (3,'edge-two.example.test',22,'test','active','{wireguard}')`); err != nil {
		t.Fatal(err)
	}
	input := managedFiniteInput()
	limit := int64(2)
	input.NodeIDs = []int64{1, 2, 3}
	input.Policy.ConnectionMode = "strict"
	input.Policy.MaxConnections = &limit
	original := f.create(t, input).Account
	seats, err := nodesvc.New(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	reserve := func(node int64, instance string, want bool) {
		t.Helper()
		held, err := seats.HoldSeat(f.ctx, node, original.Username, "wireguard", instance)
		if err != nil || held != want {
			t.Fatalf("unexpected central decision for node %d: %t, %v", node, held, err)
		}
	}
	reserve(1, "panel-peer", true)
	reserve(2, "first-remote-peer", true)
	reserve(3, "waiting-remote-peer", false)
	f.complete(t, wgServicePGNodeOne)
	raised := int64(3)
	updated := mutationChange(t, f, original, mutationOperation(992), ChangeInput{
		Policy: users.PolicyChange{MaxConnections: users.Field[*int64]{Present: true, Value: &raised}},
	}).Account
	if updated.ResourceID != original.ResourceID || updated.Username != original.Username || updated.Policy.WireGuardDevices != 3 {
		t.Fatal("cap edit changed the account identity or failed to raise profile capacity")
	}
	reserve(3, "waiting-remote-peer", true)
	var retained int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_seats WHERE resource_id=$1`, original.ResourceID).Scan(&retained); err != nil || retained != 3 {
		t.Fatal("recovery displaced another node or added an extra seat", retained, err)
	}
}
