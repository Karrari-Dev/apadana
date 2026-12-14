package nodesvc

import (
	"errors"
	"testing"
	"time"
)

func TestHoldingAnAlreadyHeldSeatTakesOneReadAndKeepsTheLockedAnswers(t *testing.T) {
	pool, count, ctx := countedPool(t)
	secret := usageNode(t, ctx, pool)
	svc, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	var admin int64
	if err = pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES('SeatAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ name, policy string }{{"strictone", `{"connection_mode":"strict","max_connections":1}`}, {"wgone", `{}`}, {"gone", `{}`}} {
		if _, err = pool.Exec(ctx, `INSERT INTO user_accounts(resource_id, username, owner_id, tags, policy, active, deleted, revision, create_input, create_digest)
			VALUES (gen_random_uuid(), $1, $3, '{}', $2::jsonb, $1<>'gone', $1='gone', 1, '\x01', decode(repeat('cd',32),'hex'))`, u.name, u.policy, admin); err != nil {
			t.Fatal(err)
		}
	}
	hold := func(user, protocol, instance string) (bool, int64) {
		t.Helper()
		before := count.calls.Load()
		held, err := svc.ReserveSeat(ctx, secret, user, protocol, instance)
		if err != nil {
			t.Fatalf("%s %s %s: %v", user, protocol, instance, err)
		}
		return held, count.calls.Load() - before - 1
	}
	seats := func() string {
		var out string
		if err := pool.QueryRow(ctx, `SELECT COALESCE(string_agg(username||' '||protocol||' '||instance_id, ',' ORDER BY username, protocol, instance_id),'') FROM session_seats`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if held, _ := hold("strictone", "openvpn", "a1"); !held {
		t.Fatal("first openvpn seat refused")
	}
	held, statements := hold("strictone", "openvpn", "a1")
	if !held || statements != 1 {
		t.Fatalf("held openvpn seat again: held=%v statements=%d", held, statements)
	}
	if held, _ = hold("strictone", "l2tp", "b1"); held {
		t.Fatal("a second seat over max_connections 1 was granted")
	}
	if held, _ = hold("wgone", "wireguard", "k1"); !held {
		t.Fatal("first wireguard seat refused")
	}
	held, statements = hold("wgone", "wireguard", "k1")
	if !held || statements != 1 {
		t.Fatalf("held wireguard seat again: held=%v statements=%d", held, statements)
	}
	if held, statements = hold("wgone", "wireguard", "k2"); !held || statements == 1 {
		t.Fatalf("moved wireguard seat: held=%v statements=%d", held, statements)
	}
	if got := seats(); got != "strictone openvpn a1,wgone wireguard k2" {
		t.Fatalf("seats %q", got)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO session_seats(node_id, protocol, instance_id, resource_id, username) SELECT 3, 'wireguard', 'k3', resource_id, username FROM user_accounts WHERE username='wgone'`); err != nil {
		t.Fatal(err)
	}
	before := count.calls.Load()
	if _, err = svc.ReserveSeat(ctx, secret, "wgone", "wireguard", "k3"); !errors.Is(err, ErrStorage) || count.calls.Load()-before == 2 {
		t.Fatalf("a wireguard seat with a second row for the same user did not take the locked path: %v", err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO session_seats(node_id, protocol, instance_id, resource_id, username) SELECT 3, 'openvpn', 'g1', resource_id, username FROM user_accounts WHERE username='gone'`); err != nil {
		t.Fatal(err)
	}
	if held, _ = hold("gone", "openvpn", "g1"); held {
		t.Fatal("a deleted user's leftover seat was reported held")
	}
	if _, err = svc.ReserveSeat(ctx, secret, "nobody", "openvpn", "n1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
	const rounds = 2000
	start := time.Now()
	for range rounds {
		if held, _ = hold("strictone", "openvpn", "a1"); !held {
			t.Fatal("repeat hold refused")
		}
	}
	t.Logf("repeat hold of a held seat: %v per call", time.Since(start)/rounds)
}
