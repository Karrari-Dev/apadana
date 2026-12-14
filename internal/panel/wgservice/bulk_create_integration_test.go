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
