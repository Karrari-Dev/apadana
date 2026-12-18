package wgservice

import "testing"

func TestLocationSyncUsesOnlyTheCurrentAssignmentReceipt(t *testing.T) {
	f := wgServicePGSetup(t)
	_, err := f.pool.Exec(f.ctx, `INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,wireguard_port)
VALUES (2,'remote.example.test',22,'test','active','{wireguard}',51821)`)
	if err != nil {
		t.Fatal(err)
	}
	input := wgServicePGInput()
	input.NodeIDs = []int64{2}
	result, err := f.service.CreateBatch(f.ctx, f.token, []string{"syncreceipt"}, input)
	if err != nil || len(result.Created) != 1 {
		t.Fatalf("create: %+v %v", result, err)
	}
	account := result.Created[0].Account
	expect := func(want string) {
		t.Helper()
		states, err := f.service.LocationSync(f.ctx, f.token, []int64{account.ID})
		if err != nil || states[account.ID] != want {
			t.Fatalf("location sync = %v, %v; want %s", states, err, want)
		}
	}
	expect("wait")
	tag, err := f.pool.Exec(f.ctx, `UPDATE node_commands SET acked_at=clock_timestamp()
WHERE node_id=2 AND kind='account' AND payload->>'resource_id'=$1`, account.ResourceID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("acknowledge account command: %v %v", tag, err)
	}
	expect("done")
	_, err = f.pool.Exec(f.ctx, `UPDATE remote_assignments SET revision=revision+1 WHERE node_id=2 AND user_id=$1`, account.ID)
	if err != nil {
		t.Fatal(err)
	}
	expect("wait")
}
