package nodeagent

import (
	"fmt"
	"testing"
)

func TestUsageTotalSurvivesAReset(t *testing.T) {
	ledger := foldUsage(usageLedger{}, []counterSample{{User: "ada", Session: "openvpn:1", Upload: 100, Download: 40}})
	ledger = foldUsage(ledger, []counterSample{{User: "ada", Session: "openvpn:1", Upload: 150, Download: 40}})
	if ledger.Users["ada"].Upload != 150 || ledger.Users["ada"].Download != 40 {
		t.Fatal("growth was not added once")
	}
	ledger = foldUsage(ledger, []counterSample{{User: "ada", Session: "openvpn:1", Upload: 10, Download: 5}})
	if ledger.Users["ada"].Upload != 160 || ledger.Users["ada"].Download != 45 || ledger.Users["ada"].Sessions["openvpn:1"].Upload != 10 {
		t.Fatal("a counter that restarted lost its new bytes")
	}
	ledger = foldUsage(ledger, []counterSample{{User: "ada", Session: "openvpn:1", Upload: 30, Download: 5}})
	if ledger.Users["ada"].Upload != 180 || ledger.Users["ada"].Download != 45 {
		t.Fatal("growth after a counter reset was lost")
	}
	ledger = foldUsage(ledger, []counterSample{{User: "ada", Session: "openvpn:1", Upload: 12, Download: 5, Epoch: 1}})
	if ledger.Users["ada"].Upload != 192 || ledger.Users["ada"].Download != 50 || ledger.Users["ada"].Sessions["openvpn:1"].Upload != 12 {
		t.Fatal("a new counter epoch was ignored")
	}
	held := ledger.Users["ada"].Upload
	ledger = foldUsage(ledger, nil)
	if ledger.Users["ada"].Upload != held {
		t.Fatal("a missed read cleared the total")
	}
	upload, download := wgDirections(9, 4)
	if upload != 9 || download != 4 {
		t.Fatal("wireguard direction was swapped")
	}
}

func TestClosedDoorFollowsThePanelList(t *testing.T) {
	open := desiredAccount{Open: true, VolumeRemaining: -1}
	if accessClosed(true, open) || !accessClosed(false, open) {
		t.Fatal("an allowed account looked closed")
	}
	finished := open
	finished.VolumeRemaining = 0
	if !accessClosed(true, finished) {
		t.Fatal("a finished volume stayed open")
	}
	finished.VolumeRemaining = 40
	finished.Open = false
	if !accessClosed(true, finished) {
		t.Fatal("a closed account stayed open")
	}
	finished.Open = true
	finished.ExpiryUnix = 1
	if !accessClosed(true, finished) {
		t.Fatal("a passed date stayed open")
	}
}

func TestLimitMergeKeepsTheClientSecret(t *testing.T) {
	held := desiredAccount{Username: "ada", OpenVPNPassword: "secret", Open: true, Protocols: []string{"openvpn", "wireguard"}, SpeedKbps: 64}
	next := desiredAccount{Username: "ada", Open: false, Protocols: []string{"openvpn"}, SpeedKbps: 32, VolumeRemaining: 0, ExpiryUnix: 50}
	merged := mergeLimit(held, next)
	if merged.OpenVPNPassword != "secret" || merged.Open || merged.SpeedKbps != 32 || merged.VolumeRemaining != 0 || merged.ExpiryUnix != 50 {
		t.Fatal("the limit replaced the stored secret or skipped a field")
	}
	if len(droppedProtocols(held.Protocols, merged.Protocols)) != 1 || droppedProtocols(held.Protocols, merged.Protocols)[0] != "wireguard" {
		t.Fatal("the removed protocol stayed")
	}
}

func TestTunnelFiltersStayPerAddress(t *testing.T) {
	const header = "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n"
	body := header + "CLIENT_LIST,ada,203.0.113.9:4000,10.74.0.2,,3,4,stamp,1700000000,ada,12,0\nCLIENT_LIST,ada,203.0.113.10:4001,10.74.0.3,,5,6,stamp,1700000001,ada,13,1\nEND\n"
	ips, ok := openVPNTunnelIPs(body)
	if !ok || len(ips["ada"]) != 2 || ips["ada"][0] != "10.74.0.2" || ips["ada"][1] != "10.74.0.3" {
		t.Fatal("the real address was shaped")
	}
	previous := []rateBinding{{Protocol: "openvpn", Dev: "apnodeov0", IP: "10.74.0.2", User: "ada", Kbps: 64}}
	wanted := []rateBinding{{Protocol: "openvpn", Dev: "apnodeov0", IP: "10.74.0.3", User: "ada", Kbps: 64}}
	kept := planRates(previous, wanted, nil)
	if len(kept) != 1 || kept[0].IP != "10.74.0.3" {
		t.Fatal("a gone address kept its filter")
	}
	if kept[0].Handle == "" || filterHandle("ada", "a") == filterHandle("ada", "b") {
		t.Fatal("two addresses shared one filter")
	}
	if classFromIP("10.74.0.2") == classFromIP("10.74.0.3") || classFromIP("10.74.0.2") != "2" || kept[0].Class != "3" || classFromIP("10.74.200.17") != "c811" || classFromIP("10.74.255.255") != "" {
		t.Fatal("two addresses shared one class")
	}
	if kept[0].Handle != "3" {
		t.Fatal("an address filter did not use its own priority")
	}
	handles := map[string]bool{}
	for third := 0; third < 16; third++ {
		for fourth := 0; fourth < 256; fourth++ {
			ip := fmt.Sprintf("10.74.%d.%d", third, fourth)
			if classFromIP(ip) == "" {
				continue
			}
			plan := planRates(nil, []rateBinding{{Protocol: "openvpn", Dev: "apnodeov0", IP: ip, User: fmt.Sprintf("u%d", third*256+fourth), Kbps: 64}}, nil)
			if len(plan) != 1 || handles[plan[0].Handle] {
				t.Fatal("two addresses shared one filter priority")
			}
			handles[plan[0].Handle] = true
		}
	}
	failed := planRates(previous, wanted, map[string]bool{"openvpn": true})
	if len(failed) != 1 || failed[0].IP != "10.74.0.2" {
		t.Fatal("a failed read removed the current filter")
	}
	burst, quantum := rateBurst(64)
	if burst != "4kb" || quantum != "1514" {
		t.Fatal("a slow class kept a large burst")
	}
}

func TestFinalCountersCloseTheSession(t *testing.T) {
	ledger := foldUsageAt(usageLedger{}, []counterSample{{User: "ada", Session: "l2tp:77", Upload: 100, Download: 4000}}, 1000)
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "l2tp:77", Upload: 120, Download: 4600, Final: true}}, 1002)
	if ledger.Users["ada"].Upload != 120 || ledger.Users["ada"].Download != 4600 {
		t.Fatal("the bytes after the last read were lost")
	}
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "l2tp:77", Upload: 110, Download: 4500}, {User: "ada", Session: "l2tp:77", Upload: 120, Download: 4600, Final: true}}, 1004)
	if ledger.Users["ada"].Upload != 120 || ledger.Users["ada"].Download != 4600 {
		t.Fatal("a stale read or a repeated final was counted again")
	}
	ledger = foldUsageAt(ledger, []counterSample{{User: "ada", Session: "anyconnect:9", Upload: 7, Download: 70, Final: true}}, 1005)
	if ledger.Users["ada"].Upload != 127 || ledger.Users["ada"].Download != 4670 {
		t.Fatal("a session that ended before its first read was lost")
	}
	ledger = foldUsageAt(ledger, nil, 1005+endedKeep+1)
	if len(ledger.Users["ada"].Sessions) != 0 || ledger.Users["ada"].Upload != 127 {
		t.Fatal("ended sessions were not dropped or the total changed")
	}
}
