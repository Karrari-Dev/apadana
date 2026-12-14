package nodesvc

import "testing"

func TestASecondDeviceIsNotSeatedOverAStrictCap(t *testing.T) {
	pool, ctx := proofPool(t)
	usageNode(t, ctx, pool)
	s, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	var admin int64
	if err = pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('DevAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ name, policy string }{{"twodevone", `{"connection_mode":"strict","max_connections":1,"wireguard_devices":2}`}, {"twodevtwo", `{"connection_mode":"strict","max_connections":2,"wireguard_devices":2}`}} {
		if _, err = pool.Exec(ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
			VALUES (gen_random_uuid(), $1, $3, '{}', $2::jsonb, true, false, 1, '\x01', decode(repeat('cd',32),'hex'))`, u.name, u.policy, admin); err != nil {
			t.Fatal(err)
		}
	}
	rows := []LiveSession{
		{Protocol: "wireguard", SessionID: "devkey1", Username: "twodevone", Connected: 1796690000},
		{Protocol: "wireguard", SessionID: "devkey2", Username: "twodevone", Connected: 1796690001},
		{Protocol: "wireguard", SessionID: "ctlkey1", Username: "twodevtwo", Connected: 1796690000},
		{Protocol: "wireguard", SessionID: "ctlkey2", Username: "twodevtwo", Connected: 1796690001},
	}
	if err = s.replaceLive(ctx, 3, rows, []string{"wireguard"}); err != nil {
		t.Fatal(err)
	}
	seats := func(user string) int {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM session_seats WHERE username=$1`, user).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := seats("twodevone"); n != 1 {
		t.Fatalf("a strict cap-1 user with two devices holds %d seats", n)
	}
	if n := seats("twodevtwo"); n != 2 {
		t.Fatalf("control: a cap-2 user's two devices hold %d seats", n)
	}
}
