package wgservice

import "testing"

func TestBulkCreateKeepsABadNameFromTheOthers(t *testing.T) {
	f := wgServicePGSetup(t)
	before := f.service.PlannedReloads("wireguard")
	input := wgServicePGInput()
	outcome, err := f.service.CreateBatch(f.ctx, f.token, []string{"bulkone", "bad name", "mamad", "bulktwo"}, input)
	if err != nil || len(outcome.Created) != 2 || len(outcome.Failed) != 2 {
		t.Fatalf("created=%d failed=%d err=%v", len(outcome.Created), len(outcome.Failed), err)
	}
	if outcome.Created[0].Account.Username == "mamad" || outcome.Created[1].Account.Username == "mamad" || outcome.Created[0].Account.Username == "bad name" {
		t.Fatal("a rejected name was created")
	}
	if f.service.PlannedReloads("wireguard") != before+1 || f.service.PlannedReloads("openvpn") != 0 || f.service.PlannedReloads("anyconnect") != 0 || f.service.PlannedReloads("l2tp") != 0 {
		t.Fatal("batch planned more than one wireguard reload")
	}
	ready, err := f.service.BulkReady(f.ctx, f.token, []int64{outcome.Created[0].Account.ID, outcome.Created[1].Account.ID}, outcome.Since, input.Policy)
	if err != nil || len(ready) != 0 {
		t.Fatalf("unacknowledged users were ready: %v %v", ready, err)
	}
}

func TestBulkCreateRemoteOnlyWireGuardDoesNotTreatNodeRevisionAsAccountProof(t *testing.T) {
	f := wgServicePGSetup(t)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,wireguard_port) VALUES(2,'remote.example.test',22,'test','active','{wireguard}',51821)`); err != nil {
		t.Fatalf("create remote fixture: %v", err)
	}
	input := wgServicePGInput()
	input.NodeIDs = []int64{2}
	if f.service.BulkCanObserveAcknowledgment(f.ctx, input) {
		t.Fatal("bulk waits for local acknowledgment on a remote-only selection")
	}
	outcome, err := f.service.CreateBatch(f.ctx, f.token, []string{"remoteonly"}, input)
	if err != nil || len(outcome.Created) != 1 || len(outcome.Failed) != 0 {
		t.Fatalf("created=%d failed=%d err=%v", len(outcome.Created), len(outcome.Failed), err)
	}
	id := outcome.Created[0].Account.ID
	var revision int64
	if err := f.pool.QueryRow(f.ctx, `SELECT revision FROM remote_assignments WHERE user_id=$1 AND node_id=2`, id).Scan(&revision); err != nil || revision < 1 {
		t.Fatalf("remote assignment revision=%d err=%v", revision, err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE remote_nodes SET applied_revision=$1, last_heartbeat_at=clock_timestamp() WHERE id=2`, revision); err != nil {
		t.Fatalf("simulate node-wide revision receipt: %v", err)
	}
	views, err := f.service.ProjectUsers(f.ctx, f.token, []int64{id})
	if err != nil || len(views) != 1 || len(views[id].Sync) != 0 {
		t.Fatalf("remote-only user should have no local binding proof: views=%d err=%v", len(views), err)
	}
	ready, err := f.service.BulkReady(f.ctx, f.token, []int64{id}, outcome.Since, input.Policy)
	if err != nil || len(ready) != 0 {
		t.Fatalf("node-wide revision was incorrectly accepted as account proof: ready=%v err=%v", ready, err)
	}
}
