package nodesvc

import "testing"

func TestMainOpenVPNReusesAnAddressAfterThePreviousAccountWasDeleted(t *testing.T) {
	pool, ctx := proofPool(t)
	usageNode(t, ctx, pool)
	service, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	var admin int64
	if err := pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
VALUES('RecycleAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"old_deleted", "new_client", "active_other", "capped_client"} {
		if _, err := pool.Exec(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
VALUES (gen_random_uuid(),$1,$2,'{}','{"connection_mode":"strict","max_connections":1}',true,false,1,'\x01',decode(repeat('ce',32),'hex'))`, name, admin); err != nil {
			t.Fatalf("seed account %d: %v", i, err)
		}
	}
	hold := func(node int64, user, proto, token string, want bool) {
		t.Helper()
		got, err := service.HoldSeat(ctx, node, user, proto, token)
		if err != nil || got != want {
			t.Fatalf("HoldSeat(%d, %s, %s, %s) = %t, %v; want %t", node, user, proto, token, got, err, want)
		}
	}
	hold(1, "old_deleted", "openvpn", "recycled", true)
	hold(1, "active_other", "openvpn", "live", true)
	hold(1, "capped_client", "openvpn", "own", true)
	if _, err := pool.Exec(ctx, `INSERT INTO session_seats(node_id,protocol,instance_id,resource_id,username)
SELECT 1,'anyconnect','recycled',resource_id,username FROM user_accounts WHERE username='old_deleted'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE user_accounts SET active=false,deleted=true WHERE username='old_deleted'`); err != nil {
		t.Fatal(err)
	}
	hold(1, "capped_client", "openvpn", "recycled", false)
	hold(1, "new_client", "anyconnect", "recycled", false)
	hold(1, "new_client", "openvpn", "live", false)
	hold(1, "new_client", "openvpn", "recycled", true)
	if err := service.ReleaseSeat(ctx, 1, "old_deleted", "openvpn", "recycled"); err != nil {
		t.Fatal(err)
	}
	var name string
	if err := pool.QueryRow(ctx, `SELECT username FROM session_seats WHERE node_id=1 AND protocol='openvpn' AND instance_id='recycled'`).Scan(&name); err != nil || name != "new_client" {
		t.Fatalf("prior account's delayed release affected a new session: %q, %v", name, err)
	}
}
