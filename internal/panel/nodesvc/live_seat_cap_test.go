package nodesvc

import (
	"testing"
)

func TestAHeartbeatDoesNotSeatALiveSessionOverAStrictCap(t *testing.T) {
	pool, ctx := proofPool(t)
	usageNode(t, ctx, pool)
	s, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	var admin int64
	if err = pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('CapAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ name, policy string }{{"capone", `{"connection_mode":"strict","max_connections":1}`}, {"unlimone", `{"connection_mode":"unlimited","max_connections":1}`}} {
		if _, err = pool.Exec(ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
			VALUES (gen_random_uuid(), $1, $3, '{}', $2::jsonb, true, false, 1, '\x01', decode(repeat('cd',32),'hex'))`, u.name, u.policy, admin); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = pool.Exec(ctx, `INSERT INTO session_seats(node_id, protocol, instance_id, resource_id, username) SELECT 1, 'openvpn', 'panel'||username, resource_id, username FROM user_accounts WHERE username IN ('capone','unlimone')`); err != nil {
		t.Fatal(err)
	}
	rows := []LiveSession{
		{Protocol: "wireguard", SessionID: "wgcap", Username: "capone", Connected: 1796690000},
		{Protocol: "wireguard", SessionID: "wgunlim", Username: "unlimone", Connected: 1796690000},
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
	if n := seats("capone"); n != 1 {
		t.Fatalf("a strict cap-1 user holds %d seats after a node reported a second live session", n)
	}
	if n := seats("unlimone"); n != 2 {
		t.Fatalf("control: an unlimited-mode user's live session was not seated (%d seats)", n)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM session_seats WHERE node_id=1 AND username='capone'`); err != nil {
		t.Fatal(err)
	}
	if err = s.replaceLive(ctx, 3, rows, []string{"wireguard"}); err != nil {
		t.Fatal(err)
	}
	if n := seats("capone"); n != 1 {
		t.Fatalf("with room again the live session was not seated (%d seats)", n)
	}
}
