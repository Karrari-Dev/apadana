package wgservice

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const nodeLimitsLiveOld = `EXISTS(SELECT 1 FROM remote_live_sessions s WHERE s.node_id=a.node_id AND ((s.resource_id IS NOT NULL AND s.resource_id=u.resource_id) OR (s.resource_id IS NULL AND s.username=u.username)))`

func nodeLimitsLiveRig(t *testing.T) *wgServicePGFixture {
	t.Helper()
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.Username = "LiveTemplate"
	template := f.create(t, input).Account
	var cols string
	if err := f.pool.QueryRow(f.ctx, `SELECT string_agg(quote_ident(column_name), ',' ORDER BY ordinal_position) FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='user_accounts' AND column_name NOT IN ('id','username','resource_id') AND is_generated='NEVER'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO user_accounts(username,resource_id,` + cols + `) SELECT 'lv'||lpad(g::text,3,'0'), gen_random_uuid(), ` + cols + ` FROM user_accounts, generate_series(1,434) g WHERE id=` + fmt.Sprint(template.ID),
		`INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash) VALUES (2, '127.0.0.1', 9, 'a', 'active', '{wireguard}', decode(repeat('ab',32),'hex'))`,
		`INSERT INTO user_locations(id,node_id,name,is_main) SELECT 3, gen_random_uuid(), 'n3', false WHERE NOT EXISTS(SELECT 1 FROM user_locations WHERE id=3)`,
		`INSERT INTO remote_nodes(id, address, ssh_port, region, status, protocols, credential_hash) VALUES (3, '127.0.0.2', 9, 'b', 'active', '{wireguard}', decode(repeat('cd',32),'hex'))`,
		`INSERT INTO remote_assignments(node_id,user_id,username) SELECT 2, id, username FROM user_accounts WHERE NOT deleted`,
		`INSERT INTO remote_live_sessions(node_id,protocol,session_id,username,connected_at,resource_id) SELECT 2,'wireguard','s'||id,username,now(),resource_id FROM user_accounts WHERE username LIKE 'lv%' AND right(username,1) IN ('1','5')`,
		`INSERT INTO remote_live_sessions(node_id,protocol,session_id,username,connected_at) SELECT 2,'openvpn','o'||id,username,now() FROM user_accounts WHERE username LIKE 'lv%' AND right(username,1)='7'`,
		`INSERT INTO remote_live_sessions(node_id,protocol,session_id,username,connected_at,resource_id) SELECT 3,'wireguard','t'||id,username,now(),resource_id FROM user_accounts WHERE username LIKE 'lv%' AND right(username,1)='9'`,
		`ANALYZE`,
	} {
		if _, err := f.pool.Exec(f.ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func nodeLimitsLiveRun(t *testing.T, f *wgServicePGFixture, live string) (map[int64]bool, time.Duration, string) {
	t.Helper()
	q := `SELECT u.id, ` + live + ` FROM remote_assignments a JOIN user_accounts u ON u.id=a.user_id WHERE a.node_id=$1 AND NOT u.deleted ORDER BY u.id`
	out := map[int64]bool{}
	start := time.Now()
	for i := 0; i < 20; i++ {
		rows, err := f.pool.Query(f.ctx, q, int64(2))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id int64
			var on bool
			if err = rows.Scan(&id, &on); err != nil {
				t.Fatal(err)
			}
			out[id] = on
		}
		rows.Close()
	}
	took := time.Since(start) / 20
	var plan []string
	rows, err := f.pool.Query(f.ctx, `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) `+q, int64(2))
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var line string
		_ = rows.Scan(&line)
		plan = append(plan, line)
	}
	rows.Close()
	return out, took, strings.Join(plan, "\n")
}

func TestNodeLimitsLiveFlagIsFastAndUnchanged(t *testing.T) {
	f := nodeLimitsLiveRig(t)
	old, oldTook, oldPlan := nodeLimitsLiveRun(t, f, nodeLimitsLiveOld)
	now, newTook, newPlan := nodeLimitsLiveRun(t, f, nodeLimitsLive)
	t.Logf("old %v per call\n%s", oldTook, oldPlan)
	t.Logf("new %v per call\n%s", newTook, newPlan)
	if len(old) != 435 || len(now) != len(old) {
		t.Fatal("rows", len(old), len(now))
	}
	live := 0
	for id, on := range old {
		if now[id] != on {
			t.Fatalf("user %d live flag changed: old %t new %t", id, on, now[id])
		}
		if on {
			live++
		}
	}
	if live < 100 || live > 140 {
		t.Fatalf("control: %d live users, the fixture expects about 130 (node 3 sessions must not count)", live)
	}
	if strings.Contains(newPlan, "loops=435") || !strings.Contains(oldPlan, "loops=435") {
		t.Fatal("the new live flag still scans remote_live_sessions once per user")
	}
	if newTook*3 > oldTook {
		t.Fatalf("the new live flag is not clearly faster: %v vs %v", newTook, oldTook)
	}
}
