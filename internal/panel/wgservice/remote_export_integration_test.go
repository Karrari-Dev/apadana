package wgservice

import (
	"errors"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/nodesvc"
	"apadana.local/apadana/internal/panel/users"
)

func TestManagedPGRemoteOpenVPNAndL2TPExportsStayScopedAndCurrent(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Username = "Exact" + strings.Repeat("Z", 91)
	input.NodeIDs = []int64{1, 2}
	input.Policy.WireGuardEnabled = false
	input.Policy.OpenVPNEnabled = true
	input.Policy.L2TPEnabled = true
	a := f.create(t, input).Account
	link, err := f.service.SubscriptionLink(f.ctx, f.token, a.ID, false)
	if err != nil {
		t.Fatal("cannot create subscription link")
	}
	credential := strings.Repeat("c", 64)
	sum := nodesvc.HashSecret(credential)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_nodes(id,address,ssh_port,region,status,protocols,openvpn_port,credential_hash) VALUES(2,'vpn2.example.test',22,'test','active','{openvpn,l2tp}',41194,$1)`, sum[:]); err != nil {
		t.Fatal("cannot create assigned fixture node")
	}
	node, err := nodesvc.New(f.pool)
	if err != nil {
		t.Fatal("cannot create fixture node service")
	}
	ov := nodesvc.ClientConfig{Username: a.Username, Protocol: "openvpn", Filename: a.Username + ".ovpn", Content: "client\nproto udp\nremote vpn.example.test 1194\n"}
	lt := nodesvc.ClientConfig{Username: a.Username, Protocol: "l2tp", Filename: "profile.l2tp.txt", Content: "server vpn.example.test\nusername " + a.Username + "\n", Extra: strings.Repeat("E", 32)}
	if err := node.SaveConfigs(f.ctx, credential, []nodesvc.ClientConfig{ov, lt}); err != nil {
		t.Fatal("valid long profile storage rejected")
	}
	admin, err := f.service.ExportOpenVPN(f.ctx, f.token, a.ID, 2)
	if err != nil || admin.Filename != ov.Filename || !strings.Contains(admin.Content, "remote vpn2.example.test 41194\n") {
		t.Fatal("admin export not using the exact user filename and assigned node")
	}
	pub, err := f.service.SubscriptionOpenVPN(f.ctx, link.Token, 2, true)
	if err != nil || pub.Filename != ov.Filename || pub.Content != admin.Content {
		t.Fatal("public export differs from the authorized admin export")
	}
	lt.Extra = strings.Repeat("F", 32)
	if err := node.SaveConfigs(f.ctx, credential, []nodesvc.ClientConfig{lt}); err != nil {
		t.Fatal("targeted L2TP profile refresh failed")
	}
	config, err := f.service.ExportL2TP(f.ctx, f.token, a.ID, 2)
	if err != nil || config.IpsecPSK != lt.Extra {
		t.Fatal("admin export still uses the stale key")
	}
	std, err := f.service.SubscriptionL2TP(f.ctx, link.Token, 2, true)
	if err != nil || std.IpsecPSK != lt.Extra {
		t.Fatal("public export still uses the stale key")
	}
	kept, err := f.service.ExportOpenVPN(f.ctx, f.token, a.ID, 2)
	if err != nil || kept.Content != admin.Content || kept.Filename != admin.Filename {
		t.Fatal("L2TP refresh changed another protocol")
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO remote_client_configs (node_id,username,protocol,filename,content) VALUES (2,$1,'openvpn','bad.ovpn',$2)`, a.Username, ov.Content); err != nil {
		t.Fatal("cannot seed malformed stored row")
	}
	if _, err := f.service.ExportOpenVPN(f.ctx, f.token, a.ID, 2); !errors.Is(err, ErrNotReady) {
		t.Fatal("ambiguous OpenVPN export was not rejected")
	}
	if _, err := f.service.SubscriptionOpenVPN(f.ctx, link.Token, 2, true); !errors.Is(err, ErrNotReady) {
		t.Fatal("ambiguous OpenVPN subscription was not rejected")
	}
	a = mutationChange(t, f, a, mutationOperation(996), ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{1}}}).Account
	if _, err := f.service.ExportOpenVPN(f.ctx, f.token, a.ID, 2); !errors.Is(err, ErrNotFound) {
		t.Fatal("unassigned remote file was exported")
	}
	if _, err := f.service.SubscriptionOpenVPN(f.ctx, link.Token, 2, true); !errors.Is(err, ErrNotFound) {
		t.Fatal("unassigned remote file was public")
	}
}
