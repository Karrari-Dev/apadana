package httpapi

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

func TestTrafficSeriesUsesUTCWindows(t *testing.T) {
	today := time.Date(2026, 11, 29, 15, 0, 0, 0, time.FixedZone("offset", 3*3600))
	today = utcDay(today)
	days := map[string]trafficPair{
		"2026-11-29": {rx: 4, tx: 6},
		"2026-06-15": {rx: 5, tx: 7},
	}
	daily, err := buildSeries("daily", today, days)
	if err != nil || len(daily) != 7 || daily[0].Start != "2026-11-23" || daily[6].Start != "2026-11-29" || daily[6].Down != 4 || daily[6].Up != 6 || daily[6].Total != 10 || daily[0].Total != 0 {
		t.Fatalf("daily series %#v %v", daily, err)
	}
	weekly, err := buildSeries("weekly", today, days)
	if err != nil || len(weekly) != 4 || weekly[0].Start != "2026-11-02" || weekly[3].Start != "2026-11-23" || weekly[3].Total != 10 || weekly[0].Total != 0 {
		t.Fatalf("weekly series %#v %v", weekly, err)
	}
	monthly, err := buildSeries("monthly", today, days)
	if err != nil || len(monthly) != 6 || monthly[0].Start != "2026-06-01" || monthly[0].Down != 5 || monthly[0].Up != 7 || monthly[0].Total != 12 || monthly[5].Start != "2026-11-01" || monthly[5].Total != 10 {
		t.Fatalf("monthly series %#v %v", monthly, err)
	}
}

func TestTrafficProtocolsKeepThePageOrder(t *testing.T) {
	got, err := trafficProtocols(map[string]trafficPair{
		"ocserv":    {rx: 2, tx: 3},
		"l2tp":      {rx: 1, tx: 1},
		"openvpn":   {},
		"wireguard": {rx: 8, tx: 1},
	})
	if err != nil || len(got) != 3 || got[0].Protocol != "wireguard" || got[0].Total != 9 || got[1].Protocol != "anyconnect" || got[1].Total != 5 || got[2].Protocol != "l2tp_ipsec" || got[2].RX != 1 || got[2].TX != 1 {
		t.Fatalf("%#v %v", got, err)
	}
	empty, err := trafficProtocols(nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("empty protocol list")
	}
}

func TestAllTrafficProtocolsListsEveryProtocol(t *testing.T) {
	got, err := allTrafficProtocols(map[string]trafficPair{"ocserv": {rx: 2, tx: 3}, "wireguard": {rx: 8, tx: 1}})
	if err != nil || len(got) != 4 || got[0].Protocol != "openvpn" || got[0].Total != 0 || got[1].Protocol != "wireguard" || got[1].Total != 9 || got[2].Protocol != "anyconnect" || got[2].Total != 5 || got[3].Protocol != "l2tp_ipsec" || got[3].Total != 0 {
		t.Fatalf("%#v %v", got, err)
	}
	empty, err := allTrafficProtocols(nil)
	if err != nil || len(empty) != 4 {
		t.Fatalf("%#v %v", empty, err)
	}
}

func TestNodeTrafficSplitsTheVisibleTotal(t *testing.T) {
	local := map[string]trafficPair{"u": {rx: 10}}
	parts := map[string][]trafficNodePart{"u": {{id: 1, label: "main", rx: 1}, {id: 2, label: "edge", rx: 2}}}
	remote := map[string][]trafficNodePart{"u": {{id: 2, label: "edge", rx: 4, tx: 1}}}
	got, err := assignNodeTraffic(local, parts, remote, 1, "main")
	if err != nil || len(got) != 2 || got[0].ID != 2 || got[0].RX != 11 || got[0].TX != 1 || got[0].Total != 12 || got[1].ID != 1 || got[1].RX != 3 || got[1].TX != 0 || got[1].Total != 3 {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestNodeTrafficWithoutALifetimeUsesTheMainNode(t *testing.T) {
	got, err := assignNodeTraffic(map[string]trafficPair{"u": {rx: 2, tx: 3}}, nil, nil, 1, "server")
	if err != nil || len(got) != 1 || got[0].ID != 1 || got[0].Label != "server" || got[0].RX != 2 || got[0].TX != 3 || got[0].Total != 5 {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestLiveTrafficCountsOnlyTheOwnersSessions(t *testing.T) {
	rows := []wgservice.LiveObserved{
		{Protocol: "openvpn", Subject: "acct", Up: 2, Down: 5},
		{Protocol: "wireguard", Subject: "other", Up: 9, Down: 9},
		{Protocol: "anyconnect", Subject: "mina", Up: 1},
	}
	count, bytes, by, err := liveTraffic(rows, map[string]struct{}{"acct": {}, "mina": {}})
	if err != nil || count != 2 || bytes != 8 || len(by) != 2 || by[0].Protocol != "openvpn" || by[0].RX != 5 || by[0].TX != 2 || by[1].Protocol != "anyconnect" || by[1].TX != 1 || by[1].RX != 0 {
		t.Fatalf("count=%d bytes=%d %#v %v", count, bytes, by, err)
	}
}
