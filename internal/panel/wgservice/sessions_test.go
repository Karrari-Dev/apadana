package wgservice

import "testing"

func TestOpenVPNSessionsKeepEachDevice(t *testing.T) {
	const name = "11111111-1111-4111-8111-111111111111"
	observed := []ObservedSession{
		{Name: name, ClientID: "0", RealHost: "127.0.0.1", Upload: 3, Download: 4, Connected: 1700000000},
		{Name: name, ClientID: "1", RealHost: "127.0.0.2", Upload: 5, Download: 6, Connected: 1700000001},
		{Name: "22222222-2222-4222-8222-222222222222", ClientID: "2", RealHost: "127.0.0.3", Upload: 1, Download: 1, Connected: 1700000002},
	}
	users := map[string]sessionIdentity{name: {id: 7, username: "device-user", nodeID: 1, nodeName: "local"}}
	rows, err := projectOpenVPNSessions(observed, users)
	if err != nil || len(rows) != 2 || rows[0].UserID != 7 || rows[1].UserID != 7 || rows[0].SessionID == rows[1].SessionID || rows[0].Username != "device-user" || rows[1].Protocol != "openvpn" {
		t.Fatal("two devices were not two rows")
	}
	if rows[0].BytesUp != 3 || rows[0].BytesDown != 4 || rows[1].BytesUp != 5 || !rows[0].Active || rows[0].ClientIP == rows[1].ClientIP {
		t.Fatal("session counters")
	}
	if _, err = projectOpenVPNSessions([]ObservedSession{observed[0], observed[0]}, users); err == nil {
		t.Fatal("a repeated device was accepted")
	}
	if _, err = observedNames(append(observed, ObservedSession{Name: name, ClientID: "3"})); err == nil {
		t.Fatal("a session without an address was accepted")
	}
}

func TestLiveSessionsKeepEachRealDevice(t *testing.T) {
	const name = "11111111-1111-4111-8111-111111111111"
	byResource := map[string]sessionIdentity{name: {id: 7, username: "device-user", nodeID: 1, nodeName: "local"}}
	byName := map[string]sessionIdentity{"device-user": {id: 7, username: "device-user", nodeID: 1, nodeName: "local"}}
	rows := projectLive([]LiveObserved{
		{Protocol: "openvpn", ID: "1", Subject: name, IP: "203.0.113.9", Up: 1, Down: 2, Connected: 10},
		{Protocol: "openvpn", ID: "2", Subject: name, IP: "203.0.113.10", Up: 3, Down: 4, Connected: 11},
		{Protocol: "wireguard", ID: "abcd", Subject: "device-user", Up: 8, Down: 9, Connected: 12},
		{Protocol: "wireguard", ID: "abcd", Subject: "device-user", Up: 8, Down: 9, Connected: 12},
		{Protocol: "l2tp_ipsec", ID: "9", Subject: "missing", Connected: 13},
	}, byResource, byName)
	if len(rows) != 3 || rows[0].SessionID != "openvpn:1" || rows[1].SessionID != "openvpn:2" || rows[2].SessionID != "wireguard:abcd" || rows[2].ClientIP != "" || rows[2].BytesDown != 9 {
		t.Fatal("live rows were collapsed or invented")
	}
}
