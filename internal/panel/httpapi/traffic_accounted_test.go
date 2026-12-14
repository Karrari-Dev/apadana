package httpapi

import (
	"encoding/json"
	"testing"
)

func TestAccountedReportsIncludeRemoteAndPendingTrafficWithoutGuessing(t *testing.T) {
	e := authDatabase(t)
	authSetup(t, e)
	var owner, id int64
	if err := e.pool.QueryRow(e.ctx, `SELECT id FROM identity_admins WHERE role='admin' ORDER BY id LIMIT 1`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	const resource = "24111111-1111-4111-8111-111111111111"
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO user_accounts(resource_id,username,owner_id,tags,policy,active,deleted,revision,create_input,create_digest)
 VALUES($1,'meteruser',$2,'{}','{}'::jsonb,true,false,1,'\x01',decode(repeat('00',32),'hex')) RETURNING id`, resource, owner).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO user_locations(id,node_id,name,is_main) VALUES(2,gen_random_uuid(),'edge',false)`,
		`INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols) VALUES(2,'192.0.2.1',22,'test','active','{wireguard,openvpn,anyconnect,l2tp}')`,
	} {
		if _, err := e.pool.Exec(e.ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{
		`INSERT INTO accounting_user_totals(user_id,upload_bytes,download_bytes) VALUES($1,80,120)`,
		`INSERT INTO accounting_protocol_totals(user_id,protocol,upload_bytes,download_bytes) VALUES($1,'wireguard',40,60),($1,'l2tp',40,60)`,
		`INSERT INTO accounting_billing_periods(period_id,user_id,cutoff_upload_bytes,cutoff_download_bytes,late_upload_bytes,late_download_bytes)
 VALUES('25222222-2222-4222-8222-222222222222',$1,10,20,1,2)`,
		`INSERT INTO accounting_protocol_periods(period_id,protocol,cutoff_upload_bytes,cutoff_download_bytes,late_upload_bytes,late_download_bytes)
 SELECT period_id,'wireguard',10,20,1,2 FROM accounting_billing_periods WHERE user_id=$1`,
		`INSERT INTO remote_usage(node_id,username,upload_bytes,download_bytes,owner_id) VALUES(2,'meteruser',50,91,$1)`,
		`INSERT INTO remote_usage_baselines(user_id,node_id,upload_bytes,download_bytes) VALUES($1,2,10,20)`,
		`INSERT INTO remote_usage_protocols(node_id,user_id,epoch,protocol,upload_bytes,download_bytes,base_upload_bytes,base_download_bytes)
 VALUES(2,$1,'10000000000000000000000000000000','openvpn',20,40,4,8),(2,$1,'10000000000000000000000000000000','ocserv',10,20,1,2)`,
		`INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
 VALUES($1,(clock_timestamp() AT TIME ZONE 'UTC')::date,169,109)`,
	} {
		if _, err := e.pool.Exec(e.ctx, query, resource); err != nil {
			t.Fatal(err)
		}
	}
	h := &trafficHandler{pool: e.pool, usage: fixedProtocolUsage{resource: {"openvpn": {5, 7}}}}
	out, err := h.report(e.ctx, owner, true, "daily", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary.TotalTX != 114 || out.Summary.TotalRX != 176 || out.Summary.TrafficToday != 290 || out.UnattributedRX != 21 || out.UnattributedTX != 15 {
		t.Fatalf("analytics: %#v", out)
	}
	body, err := json.Marshal(out.Summary)
	if err != nil {
		t.Fatal(err)
	}
	var summary map[string]json.RawMessage
	if err = json.Unmarshal(body, &summary); err != nil {
		t.Fatal(err)
	}
	if string(summary["traffic_today_down"]) != "176" || string(summary["traffic_today_up"]) != "114" {
		t.Fatalf("missing or incorrect current-day directions: %s", body)
	}
	if len(out.Series) != 7 || out.Series[6].Total != 290 {
		t.Fatalf("series: %+v", out.Series)
	}
	user, found, err := h.userReport(e.ctx, owner, id)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	if user.RX != 176 || user.TX != 114 || user.UnattributedRX != 21 || user.UnattributedTX != 15 || user.Daily[6].Total != 290 {
		t.Fatalf("user: %#v", user)
	}
	if len(user.ByProtocol) != 4 || user.ByProtocol[0] != (trafficProtocol{Protocol: "openvpn", RX: 39, TX: 21, Total: 60}) ||
		user.ByProtocol[1] != (trafficProtocol{Protocol: "wireguard", RX: 38, TX: 29, Total: 67}) ||
		user.ByProtocol[2] != (trafficProtocol{Protocol: "anyconnect", RX: 18, TX: 9, Total: 27}) ||
		user.ByProtocol[3] != (trafficProtocol{Protocol: "l2tp_ipsec", RX: 60, TX: 40, Total: 100}) {
		t.Fatalf("protocols: %+v", user.ByProtocol)
	}
}
