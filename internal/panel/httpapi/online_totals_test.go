package httpapi

import (
	"testing"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestOnlineUsersNeverExceedLiveSessions(t *testing.T) {
	rows := []wgservice.PublicSession{
		{UserID: 4, NodeID: 1, Protocol: "openvpn"},
		{UserID: 4, NodeID: 6, Protocol: "wireguard"},
		{UserID: 9, NodeID: 7, Protocol: "anyconnect"},
		{UserID: 12, NodeID: 1, Protocol: "l2tp_ipsec"},
		{UserID: 0, NodeID: 1, Protocol: "openvpn"},
	}
	ids := onlineIDs(rows, nil)
	counts := onlineCounts(rows)
	sessions := 0
	for _, n := range counts {
		sessions += n
	}
	if len(ids) != 3 || len(counts) != len(ids) || sessions != 4 || len(ids) > sessions {
		t.Fatalf("ids %v counts %v sessions %d", ids, counts, sessions)
	}
	if got := onlineIDs(nil, nil); len(got) != 0 || len(onlineCounts(nil)) != 0 {
		t.Fatal("empty live rows")
	}
}
