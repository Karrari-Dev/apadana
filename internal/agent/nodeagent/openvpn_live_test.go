package nodeagent

import (
	"strings"
	"testing"
)

func TestOpenVPNLiveUsesTheClientID(t *testing.T) {
	const header = "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n"
	body := header +
		"CLIENT_LIST,nodeuser,203.0.113.9:4000,10.77.50.2,,3,4,stamp,1700000000,nodeuser,12,0\n" +
		"CLIENT_LIST,nodeuser,203.0.113.10:4001,10.77.50.3,,5,6,stamp,1700000001,nodeuser,13,1\n" +
		"ROUTING_TABLE,nodeuser,10.77.50.2,,1700000000,1700000000\nEND\n"
	rows := openVPNLive(body)
	if len(rows) != 2 || rows[0].SessionID != "10x77x50x2" || rows[1].SessionID != "10x77x50x3" || strings.Contains(rows[0].SessionID, ":") {
		t.Fatal("the public address was stored as the session")
	}
	if rows[0].Username != "nodeuser" || rows[0].ClientIP != "203.0.113.9" || rows[0].RX != 3 || rows[0].TX != 4 || rows[0].Connected != 1700000000 || rows[0].Protocol != "openvpn" {
		t.Fatal("session counters")
	}
	if rows[1].ClientIP != "203.0.113.10" || rows[1].RX != 5 || rows[1].TX != 6 {
		t.Fatal("second device")
	}
	if len(openVPNLive(header+"END\n")) != 0 {
		t.Fatal("an idle service invented a session")
	}
	if len(openVPNLive("CLIENT_LIST,nodeuser,203.0.113.9:4000,10.77.50.2,,3,4,stamp,1700000000,nodeuser,12,0\n")) != 0 {
		t.Fatal("a list without its header was accepted")
	}
}

func TestOpenVPNKickUsesTheVirtualAddress(t *testing.T) {
	const header = "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n"
	body := header + "CLIENT_LIST,nodeuser,203.0.113.9:4000,10.77.50.2,,3,4,stamp,1700000000,nodeuser,12,0\nEND\n"
	line, ok := openVPNKillLine(body, "10x77x50x2", "nodeuser")
	if !ok || line != "client-kill 12\n" {
		t.Fatal("a node openvpn session was not killed")
	}
	if _, ok = openVPNKillLine(body, "10x1x2x3", "nodeuser"); ok {
		t.Fatal("an unknown virtual address was killed")
	}
	named, ok := openVPNKillLine("", "", "nodeuser")
	if !ok || named != "kill nodeuser\n" {
		t.Fatal("a username kill was dropped")
	}
}

func TestCiscoDisconnectClearsAMissingSession(t *testing.T) {
	if !ciscoDisconnectDone(false, "session id not found", true) {
		t.Fatal("a missing anyconnect session stayed listed")
	}
	if ciscoDisconnectDone(false, "ocserv busy", true) {
		t.Fatal("a live anyconnect session was forgotten")
	}
	if !ciscoDisconnectDone(false, "ocserv busy", false) {
		t.Fatal("an absent anyconnect id stayed listed")
	}
}

func TestOpenVPNAuthUsesTheLiveCount(t *testing.T) {
	if !strings.Contains(nodeOpenVPNAuth, "account-cap/$user") || !strings.Contains(nodeOpenVPNAuth, "if(have==1){ cap=filecap; other=fileother }") {
		t.Fatal("openvpn still used the frozen session count")
	}
}

func TestCiscoConnectRecordsAnUnlimitedSession(t *testing.T) {
	if strings.Contains(nodeCiscoUp, `[ -f "$capfile" ] || exit 0`) {
		t.Fatal("a user without a cap left no session")
	}
	write := strings.Index(nodeCiscoUp, `printf '%s\n' "$id" > "$live/$id"`)
	limit := strings.Index(nodeCiscoUp, `limit=1`)
	if write < 0 || limit < 0 || write < limit {
		t.Fatal("the session file is not written after the cap check")
	}
}

func TestWireGuardSessionIDHasNoColon(t *testing.T) {
	id, key, ok := wireGuardSessionID("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
	if !ok || id == "" || strings.Contains(id, ":") || len(id) != 16 || strings.Contains(key, ":") {
		t.Fatal("wireguard session id")
	}
	if hostOnly("203.0.113.8:51820") != "203.0.113.8" || hostOnly("(none)") != "" {
		t.Fatal("client address")
	}
}

func TestWireGuardHoldEndsWhenThePeerGoesQuiet(t *testing.T) {
	if !wireGuardStillHeld(100, 80, true, 130, 10) {
		t.Fatal("the disconnected session came back")
	}
	if !wireGuardStillHeld(100, 101, true, 105, 10) {
		t.Fatal("an immediate reconnect was allowed")
	}
	if wireGuardStillHeld(100, 101, true, 120, 10) {
		t.Fatal("a later handshake stayed blocked")
	}
	if wireGuardStillHeld(100, 100, false, 105, 10) {
		t.Fatal("a peer with no endpoint stayed held")
	}
}
