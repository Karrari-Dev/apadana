package nodesvc

import (
	"testing"
	"time"
)

func TestLiveSessionKeepsItsFirstSeenConnectTime(t *testing.T) {
	pool, ctx := proofPool(t)
	usageNode(t, ctx, pool)
	s, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	beat := func(handshake, openvpnAt int64) {
		t.Helper()
		rows := []LiveSession{
			{Protocol: "anyconnect", SessionID: "41", Username: "alice"},
			{Protocol: "wireguard", SessionID: "peer-a", Username: "bob", Connected: handshake},
			{Protocol: "openvpn", SessionID: "10x71x0x4", Username: "carol", Connected: openvpnAt},
		}
		if err := s.replaceLive(ctx, 3, rows, nil); err != nil {
			t.Fatal(err)
		}
	}
	read := func() map[string]time.Time {
		t.Helper()
		out := map[string]time.Time{}
		rows, err := pool.Query(ctx, `SELECT protocol, connected_at FROM remote_live_sessions WHERE node_id=3`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var protocol string
			var at time.Time
			if err := rows.Scan(&protocol, &at); err != nil {
				t.Fatal(err)
			}
			out[protocol] = at.UTC()
		}
		return out
	}
	beat(1796700000, 1796690000)
	first := read()
	time.Sleep(1100 * time.Millisecond)
	beat(1796700120, 1796690500)
	second := read()
	if !second["anyconnect"].Equal(first["anyconnect"]) {
		t.Fatalf("a session with no connect time moved from %s to %s", first["anyconnect"], second["anyconnect"])
	}
	if !second["wireguard"].Equal(time.Unix(1796700000, 0).UTC()) {
		t.Fatalf("a WireGuard session moved with its handshake: %s", second["wireguard"])
	}
	if !second["openvpn"].Equal(time.Unix(1796690500, 0).UTC()) {
		t.Fatalf("an OpenVPN session lost its reported connect time: %s", second["openvpn"])
	}
	if err := s.replaceLive(ctx, 3, nil, nil); err != nil {
		t.Fatal(err)
	}
	beat(1796700240, 1796690500)
	if third := read(); !third["wireguard"].Equal(time.Unix(1796700240, 0).UTC()) {
		t.Fatalf("a WireGuard session that came back after leaving kept the old time: %s", third["wireguard"])
	}
}
