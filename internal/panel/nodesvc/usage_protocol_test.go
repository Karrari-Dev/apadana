package nodesvc

import "testing"

func TestReusedRemoteLoginCountsOnlyTheNewAccountCounters(t *testing.T) {
	pool, ctx := proofPool(t)
	secret := usageNode(t, ctx, pool)
	s, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	var admin int64
	if err = pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
 VALUES('ReuseAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	const old = "56111111-1111-4111-8111-111111111111"
	const fresh = "56222222-2222-4222-8222-222222222222"
	const epoch = "10000000000000000000000000000000"
	insert := func(id string) {
		t.Helper()
		if _, e := pool.Exec(ctx, `WITH account AS (
 INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 VALUES($1,'reused',$2,'{}','{}'::jsonb,true,false,1,'\x01',decode(repeat('00',32),'hex')) RETURNING id,username)
 INSERT INTO remote_assignments(node_id,user_id,username) SELECT 3,id,username FROM account`, id, admin); e != nil {
			t.Fatal(e)
		}
	}
	beat := func(id string, aggregate, owned int64) {
		t.Helper()
		report := ProtocolUsageSnapshot{Epoch: epoch}
		if owned > 0 {
			report.Users = map[string]ProtocolUserUsage{id: {Epoch: epoch, Counts: map[string][2]int64{"ocserv": {owned, owned}}}}
		}
		if _, e := s.Heartbeat(ctx, secret, Heartbeat{Light: true, Upload: map[string][2]int64{"reused": {aggregate, aggregate}}, UsageOwners: map[string]string{"reused": id}, ProtocolUsage: report}); e != nil {
			t.Fatal(e)
		}
	}
	insert(old)
	beat(old, 9000, 9000)
	if _, err = pool.Exec(ctx, `UPDATE user_accounts SET username='retired', active=false, deleted=true WHERE resource_id=$1`, old); err != nil {
		t.Fatal(err)
	}
	insert(fresh)
	check := func(want int64) {
		t.Helper()
		var actual int64
		var owner string
		if e := pool.QueryRow(ctx, `SELECT upload_bytes, owner_id::text FROM remote_usage WHERE node_id=3 AND username='reused'`).Scan(&actual, &owner); e != nil || actual != want || owner != fresh {
			t.Fatalf("total=%d owner=%s expected=%d: %v", actual, owner, want, e)
		}
	}
	beat(fresh, 9168, 0)
	check(9000)
	beat(old, 9252, 9252)
	beat(fresh, 9336, 0)
	check(9000)
	beat(fresh, 9636, 300)
	beat(fresh, 9636, 300)
	check(9300)
}

func TestRemoteProtocolCountersSurviveReplayEpochChangeAndReset(t *testing.T) {
	pool, ctx := proofPool(t)
	secret := usageNode(t, ctx, pool)
	s, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	var admin int64
	if err = pool.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled)
 VALUES('DevAdmin','$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$'||repeat('A',43),'admin',1,true,false) RETURNING id`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	const allowed = "56111111-1111-4111-8111-111111111111"
	const unassigned = "56222222-2222-4222-8222-222222222222"
	if _, err = pool.Exec(ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 SELECT v.resource_id::uuid,v.username,$1,'{}','{}'::jsonb,true,false,1,'\x01',decode(repeat('00',32),'hex')
 FROM (VALUES ($2::text,'remotea'),($3::text,'remoteb')) v(resource_id,username)`, admin, allowed, unassigned); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO remote_assignments(node_id,user_id,username)
 SELECT 3,id,username FROM user_accounts WHERE resource_id=$1::uuid`, allowed); err != nil {
		t.Fatal(err)
	}

	current := "10000000000000000000000000000000"
	prev := current
	beat := func(epoch string, up, down int64) {
		t.Helper()
		_, err := s.Heartbeat(ctx, secret, Heartbeat{Light: true, ProtocolUsage: ProtocolUsageSnapshot{
			Epoch: epoch,
			Users: map[string]ProtocolUserUsage{
				allowed:    {Epoch: epoch, Counts: map[string][2]int64{"openvpn": {up, down}, "wireguard": {4, 8}, "ocserv": {2, 4}, "l2tp": {3, 5}}},
				unassigned: {Epoch: epoch, Counts: map[string][2]int64{"openvpn": {9000, 9000}}},
			},
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(wantUp, wantDown, wantRows int64) {
		t.Helper()
		var up, down, rows int64
		err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(upload_bytes-base_upload_bytes) FILTER (WHERE protocol='openvpn'),0),
 COALESCE(SUM(download_bytes-base_download_bytes) FILTER (WHERE protocol='openvpn'),0), count(*)
 FROM remote_usage_protocols`).Scan(&up, &down, &rows)
		if err != nil || up != wantUp || down != wantDown || rows != wantRows {
			t.Fatalf("report (%d,%d), %d rows: %v", up, down, rows, err)
		}
	}
	beat(current, 50, 80)
	beat(current, 55, 81)
	beat(current, 50, 80)
	check(55, 81, 4)
	if _, err = pool.Exec(ctx, `UPDATE remote_usage_protocols SET base_upload_bytes=upload_bytes,base_download_bytes=download_bytes WHERE user_id=$1`, allowed); err != nil {
		t.Fatal(err)
	}
	beat(current, 59, 85)
	check(4, 4, 4)
	current = "20000000000000000000000000000000"
	beat(current, 10, 12)
	beat(prev, 55, 82)
	check(14, 16, 8)
	if _, err = pool.Exec(ctx, `ALTER TABLE remote_usage_protocols ADD CHECK (upload_bytes < 100)`); err != nil {
		t.Fatal(err)
	}
	_, err = s.Heartbeat(ctx, secret, Heartbeat{
		Light:       true,
		Upload:      map[string][2]int64{"remotea": {900, 1200}},
		UsageOwners: map[string]string{"remotea": allowed},
		ProtocolUsage: ProtocolUsageSnapshot{Epoch: current, Users: map[string]ProtocolUserUsage{
			allowed: {Epoch: current, Counts: map[string][2]int64{"openvpn": {101, 200}}},
		}},
	})
	if err != ErrStorage {
		t.Fatalf("rejected protocol write: %v", err)
	}
	var saved bool
	if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM remote_usage WHERE node_id=3 AND username='remotea')
	OR EXISTS(SELECT 1 FROM accounting_traffic_days WHERE user_id=$1)`, allowed).Scan(&saved); err != nil || saved {
		t.Fatalf("aggregate/chart were committed without detail: %v %v", saved, err)
	}
}
