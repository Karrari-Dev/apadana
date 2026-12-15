package wgservice

import (
	"testing"

	"apadana.local/apadana/internal/panel/nodesvc"
)

func TestMainOpenVPNReleasedSeatCannotBeRecreatedByAnEarlierSample(t *testing.T) {
	f := wgServicePGSetup(t)
	var resource string
	const user, token = "stale_openvpn_sample", "10x71x0x9"
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
VALUES (gen_random_uuid(),$1,$2,'{}','{"connection_mode":"strict","max_connections":1}',true,false,1,'\x01',decode(repeat('ce',32),'hex'))
RETURNING resource_id::text`, user, f.adminID).Scan(&resource); err != nil {
		t.Fatal(err)
	}
	nodes, err := nodesvc.New(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func() {
		t.Helper()
		if err := f.service.ReconcileMainOpenVPN(f.ctx, []string{token}, []string{resource}, nil); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) {
		t.Helper()
		var got int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_seats WHERE resource_id=$1::uuid`, resource).Scan(&got); err != nil || got != want {
			t.Fatalf("seat count %d, want %d: %v", got, want, err)
		}
	}
	canHold := func(proto, id string, want bool) {
		t.Helper()
		got, err := nodes.HoldSeat(f.ctx, 1, user, proto, id)
		if err != nil || got != want {
			t.Fatalf("hold %s = %v, want %v: %v", proto, got, want, err)
		}
	}
	drop := func(proto, id string) {
		t.Helper()
		if err := nodes.ReleaseSeat(f.ctx, 1, user, proto, id); err != nil {
			t.Fatal(err)
		}
	}
	snapshot()
	count(1)
	canHold("anyconnect", "99", false)
	drop("openvpn", token)
	count(0)
	snapshot()
	count(0)
	canHold("anyconnect", "99", true)
	drop("anyconnect", "99")
	canHold("openvpn", token, true)
	snapshot()
	count(1)
}
