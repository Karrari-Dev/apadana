package wgservice

import (
	"strings"
	"testing"
)

func TestCreateFourProtocolUserAcrossThreeActiveLocations(t *testing.T) {
	for name, plain := range map[string]string{
		"typed-ascii-over-old-limit": "SyntheticFixture-24-ascii",
		"max-utf8":                   strings.Repeat("🧪", 256),
	} {
		t.Run(name, func(t *testing.T) { testFourProtocolCreate(t, plain) })
	}
}

func testFourProtocolCreate(t *testing.T, plain string) {
	t.Helper()
	f := managedPG(t)
	managedOpenVPNKey(f)
	queries := []string{
		`INSERT INTO user_locations(id,node_id,name,is_main) VALUES (3,'88888888-8888-4888-8888-888888888888','Additional third',false)`,
		`INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,credential_hash) VALUES
		(2,'192.0.2.2',22,'test','active','{wireguard,openvpn,anyconnect,l2tp}',decode(repeat('ab',32),'hex')),
		(3,'192.0.2.3',22,'test','active','{wireguard,openvpn,anyconnect,l2tp}',decode(repeat('cd',32),'hex'))`,
	}
	for _, query := range queries {
		if _, err := f.pool.Exec(f.ctx, query); err != nil {
			t.Fatal("cannot create isolated fixture locations", err)
		}
	}
	in := wgServicePGInput()
	cap := int64(2)
	in.Username = "FixtureFourProtocols"
	in.NodeIDs = []int64{1, 2, 3}
	in.Policy.ConnectionMode = "strict"
	in.Policy.MaxConnections = &cap
	in.Policy.WireGuardDevices = 1
	in.Policy.OpenVPNEnabled = true
	in.Policy.AnyConnectEnabled = true
	in.Policy.L2TPEnabled = true
	in.OpenVPNPassword = []byte("SyntheticTest-OpenVPN")
	in.AnyConnectPassword = []byte(plain)
	in.L2TPPassword = []byte(plain)
	result, err := f.service.Create(f.ctx, f.token, mutationOperation(8800), in)
	if err != nil || len(result.Account.NodeIDs) != 3 {
		t.Fatal("all-protocol user with active remote assignments was not created", err)
	}
	for _, table := range []string{"remote_assignments", "node_commands"} {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 2 {
			t.Fatalf("wrong fixture count in %s: %d (%v)", table, n, err)
		}
	}

	var matchingCommands int
	err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM node_commands WHERE kind='account' AND payload->>'anyconnect_password'=$1 AND payload->>'l2tp_password'=$1`, plain).Scan(&matchingCommands)
	if err != nil || matchingCommands != 2 {
		t.Fatalf("both remote agents did not receive the exact typed passwords: count %d", matchingCommands)
	}
	for _, table := range []string{"ocserv_accounts", "l2tp_accounts"} {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT octet_length(password_ciphertext) FROM `+table).Scan(&n); err != nil || n != len(plain)+16 {
			t.Fatalf("wrong ciphertext size for %s: %d", table, n)
		}
	}
}
