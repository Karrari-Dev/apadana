package backup

import (
	"encoding/json"
	"testing"
)

func TestParseCommandRestart(t *testing.T) {
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	op, job, source, archive, ok := ParseCommand("restart:" + id)
	if !ok || op != "restart" || job != id || source != "" || archive != "" {
		t.Fatalf("got (%q,%q,%q,%q,%v)", op, job, source, archive, ok)
	}
	if _, _, _, _, ok := ParseCommand("restart:not-a-uuid"); ok {
		t.Fatal("accepted invalid restart id")
	}
}

func TestIsTransientIdentity(t *testing.T) {
	for _, rel := range []string{
		"var/lib/apadana/openvpn/server.pid",
		"var/lib/apadana/ocserv/ocserv.lock",
		"var/lib/apadana/l2tp/xl2tpd.log",
		"var/lib/apadana/openvpn/STATUS.LOG",
	} {
		if !isTransientIdentity(rel) {
			t.Fatalf("expected transient: %s", rel)
		}
	}
	for _, rel := range []string{
		"etc/apadana/panel-api.json",
		"etc/apadana/protocol-keyring.json",
		"var/lib/apadana/openvpn/server.conf",
		"var/lib/apadana/api/ssl/fullchain.pem",
	} {
		if isTransientIdentity(rel) {
			t.Fatalf("unexpected transient: %s", rel)
		}
	}
}

func TestAdaptLocalNodeConfigPreservesHostUIDAndSocket(t *testing.T) {
	restored := []byte(`{"schema_version":2,"node_id":"node-a","api_uid":988,"api_gid":988,"socket_path":"/run/old.sock"}`)
	existing := []byte(`{"schema_version":2,"node_id":"node-b","api_uid":991,"api_gid":992,"socket_path":"/run/apadana/local-node.sock"}`)
	got := adaptHostConfig("etc/apadana/local-node.json", restored, existing)
	var doc map[string]any
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["node_id"] != "node-a" {
		t.Fatalf("node_id = %v, want node-a", doc["node_id"])
	}
	if doc["api_uid"] != float64(991) || doc["api_gid"] != float64(992) {
		t.Fatalf("uid/gid = %v/%v, want 991/992", doc["api_uid"], doc["api_gid"])
	}
	if doc["socket_path"] != "/run/apadana/local-node.sock" {
		t.Fatalf("socket_path = %v", doc["socket_path"])
	}
}

func TestAdaptNetworkConfigIPVsDomain(t *testing.T) {
	existing := []byte(`{"wireguard":{"egress_interface":"ens3","endpoint":"2.2.2.2:51820","listen_port":51820}}`)

	restoredIP := []byte(`{"node_id":"a","wireguard":{"egress_interface":"eth0","endpoint":"1.1.1.1:51821","listen_port":51821}}`)
	gotIP := adaptHostConfig("etc/apadana/network.json", restoredIP, existing)
	var docIP struct {
		NodeID    string `json:"node_id"`
		WireGuard struct {
			Egress   string `json:"egress_interface"`
			Endpoint string `json:"endpoint"`
			Port     int    `json:"listen_port"`
		} `json:"wireguard"`
	}
	if err := json.Unmarshal(gotIP, &docIP); err != nil {
		t.Fatal(err)
	}
	if docIP.NodeID != "a" || docIP.WireGuard.Egress != "ens3" || docIP.WireGuard.Endpoint != "2.2.2.2:51821" || docIP.WireGuard.Port != 51821 {
		t.Fatalf("unexpected IP adaptation: %+v", docIP)
	}

	restoredDomain := []byte(`{"node_id":"a","wireguard":{"egress_interface":"eth0","endpoint":"vpn.example.com:51821","listen_port":51821}}`)
	gotDomain := adaptHostConfig("etc/apadana/network.json", restoredDomain, existing)
	var docDomain struct {
		WireGuard struct {
			Egress   string `json:"egress_interface"`
			Endpoint string `json:"endpoint"`
		} `json:"wireguard"`
	}
	if err := json.Unmarshal(gotDomain, &docDomain); err != nil {
		t.Fatal(err)
	}
	if docDomain.WireGuard.Egress != "ens3" || docDomain.WireGuard.Endpoint != "vpn.example.com:51821" {
		t.Fatalf("unexpected domain adaptation: %+v", docDomain)
	}
}

func TestAdaptPanelAPIConfigHTTPVsHTTPSAndDomain(t *testing.T) {
	existing := []byte(`{"origin":"http://2.2.2.2:9000","listen_address":"0.0.0.0:9000"}`)

	restoredHTTP := []byte(`{"origin":"http://1.1.1.1:8443","listen_address":"0.0.0.0:8443"}`)
	gotHTTP := adaptHostConfig("etc/apadana/panel-api.json", restoredHTTP, existing)
	var docHTTP map[string]any
	if err := json.Unmarshal(gotHTTP, &docHTTP); err != nil {
		t.Fatal(err)
	}
	if docHTTP["origin"] != "http://2.2.2.2:8443" {
		t.Fatalf("origin = %v, want http://2.2.2.2:8443", docHTTP["origin"])
	}

	restoredHTTPS := []byte(`{"origin":"https://panel.example.com:8443","listen_address":"0.0.0.0:8443"}`)
	gotHTTPS := adaptHostConfig("etc/apadana/panel-api.json", restoredHTTPS, existing)
	if string(gotHTTPS) != string(restoredHTTPS) {
		t.Fatalf("https origin was modified: %s", string(gotHTTPS))
	}

	restoredHTTPSIP := []byte(`{"origin":"https://1.1.1.1:8443","listen_address":"0.0.0.0:8443"}`)
	gotHTTPSIP := adaptHostConfig("etc/apadana/panel-api.json", restoredHTTPSIP, existing)
	if string(gotHTTPSIP) != string(restoredHTTPSIP) {
		t.Fatalf("https IP origin was modified: %s", string(gotHTTPSIP))
	}

	restoredDomainHTTP := []byte(`{"origin":"http://panel.example.com:8443","listen_address":"0.0.0.0:8443"}`)
	gotDomainHTTP := adaptHostConfig("etc/apadana/panel-api.json", restoredDomainHTTP, existing)
	if string(gotDomainHTTP) != string(restoredDomainHTTP) {
		t.Fatalf("domain origin was modified: %s", string(gotDomainHTTP))
	}

	keyring := []byte(`{"active":"k1"}`)
	if string(adaptHostConfig("etc/apadana/protocol-keyring.json", keyring, []byte(`{"active":"k2"}`))) != string(keyring) {
		t.Fatal("keyring should not be adapted")
	}
}
