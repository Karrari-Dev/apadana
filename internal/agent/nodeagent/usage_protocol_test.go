package nodeagent

import (
	"encoding/json"
	"testing"
)

func TestProtocolUsageKeepsIdentityAndCountsOnlyNewBytes(t *testing.T) {
	const ada = "00000000-0000-0000-0000-000000000001"
	const bob = "00000000-0000-0000-0000-000000000002"
	var ledger usageLedger
	err := json.Unmarshal([]byte(`{"users":{"same":{"upload":55,"download":200,"sessions":{"wireguard:x":{"upload":55,"download":200}}}}}`), &ledger)
	if err != nil {
		t.Fatal(err)
	}
	samples := []counterSample{
		{User: "same", Owner: ada, Session: "wireguard:x", Upload: 75, Download: 240},
		{User: "same", Owner: ada, Session: "openvpn:10", Upload: 8, Download: 80},
		{User: "same", Owner: ada, Session: "anyconnect:11", Upload: 4, Download: 44},
		{User: "same", Owner: ada, Session: "l2tp:12", Upload: 5, Download: 100},
		{User: "same", Owner: ada, Session: "wireguard:x", Upload: 75, Download: 240},
		{User: "same", Owner: bob, Session: "openvpn:11", Upload: 7, Download: 9},
		{User: "same", Owner: bob, Session: "l2tp:12", Upload: 8, Download: 103, Final: true},
	}
	first := foldUsageAt(ledger, samples[:4], 1000)
	second := foldUsageAt(first, samples[4:], 1001)
	if got := first.Protocols[ada]["l2tp"]; got != [2]int64{5, 100} {
		t.Fatalf("previous ledger changed: %v", got)
	}
	want := map[string][2]int64{"wireguard": {20, 40}, "openvpn": {8, 80}, "ocserv": {4, 44}, "l2tp": {8, 103}}
	for name, pair := range want {
		if got := second.Protocols[ada][name]; got != pair {
			t.Errorf("%s: got %v, want %v", name, got, pair)
		}
	}
	if got := second.Protocols[bob]["openvpn"]; got != [2]int64{7, 9} || len(second.Protocols[bob]) != 1 {
		t.Errorf("replacement account: %#v", second.Protocols[bob])
	}
}

func TestPruneProtocolOwnersKeepsReassignedBytesIsolated(t *testing.T) {
	const ada = "00000000-0000-0000-0000-000000000001"
	const bob = "00000000-0000-0000-0000-000000000002"
	before := foldUsageAt(usageLedger{}, []counterSample{
		{User: "same", Owner: ada, Session: "wireguard:x", Upload: 75, Download: 240},
		{User: "other", Owner: bob, Session: "wireguard:y", Upload: 7, Download: 2},
	}, 123)
	before.ProtocolEpochs[ada] = "epoch-a"
	before.ProtocolEpochs[bob] = "epoch-b"
	after, changed := pruneProtocolUsage(before, map[string]string{"renamed": bob})
	if !changed || len(after.Protocols) != 1 || after.ProtocolEpochs[ada] != "" || after.ProtocolEpochs[bob] != "epoch-b" {
		t.Fatalf("pruned identities: %+v", after)
	}
	if len(before.Protocols) != 2 || before.Users["same"].Sessions["wireguard:x"].Owner != ada {
		t.Fatal("snapshot mutated")
	}
	next := foldUsageAt(after, []counterSample{
		{User: "same", Owner: bob, Session: "wireguard:x", Upload: 80, Download: 245, Final: true},
	}, 127)
	if got := next.Protocols[bob]["wireguard"]; got != [2]int64{7, 2} {
		t.Fatalf("stale final charged to replacement owner: %v", got)
	}
}
