package install

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func renderFixture(t *testing.T) (Request, inputs, material) {
	t.Helper()
	r := syntheticRequest()
	m, seed, e := newMaterial()
	if e != nil {
		t.Fatal("fixture material")
	}
	clear(seed[:])
	in := inputs{release: releaseInput{1, Version, strings.Repeat("a", 64), strings.Repeat("b", 40), strings.Repeat("c", 64)}, files: make([]inputFile, 3)}
	in.files[0].data = []byte("synthetic certificate bytes")
	in.files[1].data = []byte("synthetic private bytes")
	return r, in, m
}
func TestInstallRenderPreservesRoleSchemasAndKeyDomains(t *testing.T) {
	r, in, m := renderFixture(t)
	defer m.clear()
	files, e := renderFiles(r, in, m, 45001, 45001)
	if e != nil {
		t.Fatal("render rejected")
	}
	by := map[string]managedFile{}
	for i := range files {
		f := files[i]
		defer files[i].clear()
		if !ownedPath(f.path) || by[f.path].path != "" {
			t.Fatal("unowned or duplicate output")
		}
		by[f.path] = f
	}
	var api map[string]json.RawMessage
	if json.Unmarshal(by[configDirectory+"/panel-api.json"].data, &api) != nil || len(api) != 11 {
		t.Fatal("API disk schema invalid")
	}
	if string(api["schema_version"]) != "2" || string(api["node_id"]) != `"`+m.NodeID+`"` {
		t.Fatal("API operational identity/schema missing")
	}
	for _, key := range []string{"binding", "issuer", "vault_keyring_file"} {
		if _, ok := api[key]; ok {
			t.Fatal("commercial configuration survived renderer")
		}
	}
	if _, ok := api["managed_policies"]; ok || string(api["runtime_directory"]) != `"/var/lib/apadana/api"` {
		t.Fatal("managed API boundary disabled")
	}
	var node map[string]json.RawMessage
	if json.Unmarshal(by[configDirectory+"/local-node.json"].data, &node) != nil || len(node) != 9 {
		t.Fatal("local-node disk schema invalid")
	}
	if string(node["policy_directory"]) != `"/var/lib/apadana/policy"` {
		t.Fatal("managed root policy directory missing")
	}
	if string(node["schema_version"]) != "2" || string(node["node_id"]) != string(api["node_id"]) || string(node["namespace_id"]) != `"`+m.NamespaceID+`"` {
		t.Fatal("ROOT operational identity/schema mismatch")
	}
	for _, key := range []string{"binding", "issuer", "license_keys", "attestation_keys"} {
		if _, ok := node[key]; ok {
			t.Fatal("commercial ROOT configuration survived renderer")
		}
	}
	if _, ok := by[configDirectory+"/vault-keyring.json"]; ok {
		t.Fatal("commercial vault file survived renderer")
	}
	if by[configDirectory+"/wireguard-server.key"].uid != 0 || by[configDirectory+"/panel-api.json"].uid != 45001 || by[configDirectory+"/local-node.json"].uid != 0 {
		t.Fatal("privilege ownership mismatch")
	}
	if bytes.Contains(by[configDirectory+"/network.json"].data, []byte(base64.StdEncoding.EncodeToString(m.WGPrivate[:]))) {
		t.Fatal("private key in public network intent")
	}
}
func TestInstallPostgresConfigNeverTargetsExistingCluster(t *testing.T) {
	r, in, m := renderFixture(t)
	defer m.clear()
	files, e := renderFiles(r, in, m, 45001, 45001)
	if e != nil {
		t.Fatal("render rejected")
	}
	for i := range files {
		defer files[i].clear()
		if strings.Contains(files[i].path, "postgresql") {
			s := string(files[i].data)
			if strings.Contains(s, "/etc/postgresql/") || strings.Contains(s, "/run/postgresql") || strings.Contains(s, "trust") {
				t.Fatal("global cluster or permissive authentication")
			}
			if strings.HasSuffix(files[i].path, "postgresql.conf") && (!strings.Contains(s, "listen_addresses = ''") || !strings.Contains(s, "fsync = on") || !strings.Contains(s, "synchronous_commit = on")) {
				t.Fatal("private socket/durability setting missing")
			}
		}
	}
}
func TestInstallUnitsHaveFixedRoleAndPrivilegeBoundaries(t *testing.T) {
	units := renderUnits()
	if len(units) != 5 {
		t.Fatal("unexpected role count")
	}
	for _, name := range []string{"apadana-panel.service", "apadana-local-node.service", "apadana-local-node.socket", "apadana-postgresql.service", "apadana-network.service"} {
		t.Run(name, func(t *testing.T) {
			s := units[name]
			if strings.Contains(s, "/bin/bash") || strings.Contains(s, "/bin/sh ") || strings.Contains(s, "python") || strings.Contains(s, "ExecStop=") || strings.Contains(s, "wg-quick") {
				t.Fatal("shell or teardown runtime present")
			}
			if strings.HasSuffix(name, ".service") && !strings.Contains(s, "NoNewPrivileges=yes") {
				t.Fatal("missing privilege restriction")
			}
			if name != "apadana-local-node.service" && strings.Contains(s, "/openvpn") {
				t.Fatal("only the root local node may own the private OpenVPN directory")
			}
			switch name {
			case "apadana-panel.service":
				if !strings.Contains(s, "After=apadana-postgresql.service\n") || !strings.Contains(s, "Requires=apadana-postgresql.service\n") || !strings.Contains(s, "Wants=apadana-local-node.socket\n") || strings.Contains(s, "After=apadana-postgresql.service apadana-local-node.socket") || strings.Contains(s, "Requires=apadana-postgresql.service apadana-local-node.socket") {
					t.Fatal("VPN recovery failure must not block the independent HTTPS API")
				}
				if !strings.Contains(s, "After=network-online.target\n") || !strings.Contains(s, "Wants=network-online.target\n") {
					t.Fatal("the panel API can start before its listen address exists")
				}
				if !strings.Contains(s, "User=apadana\n") || !strings.Contains(s, "CapabilityBoundingSet=\n") || !strings.Contains(s, productBinary+" serve --config ") {
					t.Fatal("API role boundary")
				}
			case "apadana-local-node.service":
				if !strings.Contains(s, "User=root\n") || !strings.Contains(s, productBinary+" local-node --config ") {
					t.Fatal("local node boundary")
				}
				if !strings.Contains(s, "ReadWritePaths="+dataDirectory+"/local-node "+dataDirectory+"/policy -"+dataDirectory+"/openvpn -"+dataDirectory+"/ocserv -"+dataDirectory+"/l2tp "+dataDirectory+"/wireguard -/etc/ppp\n") || !strings.Contains(s, "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET\n") || !strings.Contains(s, "CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETGID CAP_SETUID\n") || !strings.Contains(s, "AmbientCapabilities=CAP_SETUID\n") || !strings.Contains(s, "NoNewPrivileges=yes\n") || strings.Contains(s, "/etc/openvpn") || strings.Contains(s, "/etc/ocserv") {
					t.Fatal("local node cannot supervise its private OpenVPN directory")
				}
			case "apadana-local-node.socket":
				if !strings.Contains(s, "SocketMode=0660") || !strings.Contains(s, "FileDescriptorName=apadana-local-node") || !strings.Contains(s, "RemoveOnStop=yes") || !strings.Contains(s, "RuntimeDirectory=apadana\n") {
					t.Fatal("socket activation ownership")
				}
				if strings.Contains(s, "Requires=apadana-network.service") || strings.Contains(s, "After=apadana-network.service") {
					t.Fatal("socket boot must not wait on the network oneshot")
				}
			case "apadana-postgresql.service":
				if !strings.Contains(s, "User=postgres\n") || !strings.Contains(s, "ReadWritePaths="+postgresData+" "+postgresSocket) {
					t.Fatal("dedicated PG boundary")
				}
			case "apadana-network.service":
				if !strings.Contains(s, productBinary+" network-up") || !strings.Contains(s, "RemainAfterExit=yes") || !strings.Contains(s, "ProtectKernelTunables=no") {
					t.Fatal("owned network role boundary")
				}
				if !strings.Contains(s, "After=network-online.target apadana-postgresql.service\n") || !strings.Contains(s, "Wants=network-online.target apadana-postgresql.service\n") || !strings.Contains(s, "ReadWritePaths=/proc/sys/net/ipv4/ip_forward "+dataDirectory+"/local-node "+dataDirectory+"/policy "+stateDirectory+"\n") {
					t.Fatal("closed recovery must observe the PG runtime dir and own the real journal lock")
				}
			}
		})
	}
}

func TestPostgres14UnitKeepsStatisticsSocket(t *testing.T) {
	for major, want := range map[int]string{14: "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n", 15: "RestrictAddressFamilies=AF_UNIX\n", 16: "RestrictAddressFamilies=AF_UNIX\n"} {
		unit := renderUnits(major)["apadana-postgresql.service"]
		if !strings.Contains(unit, want) {
			t.Fatalf("pg %d unit lacks %q", major, want)
		}
	}
}
