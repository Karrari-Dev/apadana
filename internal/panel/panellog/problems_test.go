package panellog

import "strings"
import "testing"

func TestOpenProblemsStaySpecificAndClearTogether(t *testing.T) {
	picture := Picture{
		Host: []Fact{
			{ID: "local-node", Status: "active"},
			{ID: "wireguard", Status: "inactive", Detail: "bind: address already in use"},
			{ID: "openvpn", Status: "active"},
			{ID: "panel", Status: "active"},
		},
		Nodes: []NodeFact{{
			ID: 2, Name: "edge", Status: "active",
			Services: []Fact{{ID: "wireguard", Status: "failed", Detail: "unit failed"}},
		}},
		Applies: []ApplyFact{{NodeID: 2, NodeName: "edge", Username: "waiting-user", Detail: ""}},
	}
	got := Collect(picture)
	if len(got) != 3 {
		t.Fatalf("open %d", len(got))
	}
	if got[0].Key != "host:wireguard" || !strings.Contains(got[0].Message, "address already in use") {
		t.Fatal(got[0])
	}
	if got[1].Key != "node:2:wireguard" {
		t.Fatal(got[1])
	}
	picture.Host[0].Status = "failed"
	picture.Host[1].Status = "inactive"
	down := Collect(picture)
	for _, item := range down {
		if strings.HasPrefix(item.Key, "host:") && item.Key != "host:local-node" {
			t.Fatal(item.Key)
		}
	}
	picture.Nodes[0].Status = "offline"
	picture.Nodes[0].Services = []Fact{
		{ID: "openvpn", Status: "failed"},
		{ID: "wireguard", Status: "failed"},
		{ID: "anyconnect", Status: "failed"},
		{ID: "l2tp", Status: "failed"},
	}
	offline := Collect(picture)
	protocols := 0
	for _, item := range offline {
		if strings.HasPrefix(item.Key, "node:2:") {
			protocols++
		}
		if strings.HasPrefix(item.Key, "apply:") {
			t.Fatal("offline apply")
		}
	}
	if protocols != 0 {
		t.Fatal(protocols)
	}
	picture = Picture{Host: []Fact{{ID: "wireguard", Status: "activating"}}}
	if len(Collect(picture)) != 0 {
		t.Fatal("restart in progress")
	}
	if len(Collect(Picture{Applies: []ApplyFact{{NodeID: 4, NodeName: "edge", Username: "", Detail: "still waiting"}}})) != 0 {
		t.Fatal("waiting")
	}
	picture = Picture{Applies: []ApplyFact{{NodeID: 4, NodeName: "edge", Username: "one", Detail: "chap rejected"}}}
	faults := Collect(picture)
	if len(faults) != 1 || !strings.Contains(faults[0].Message, "chap rejected") || strings.Contains(faults[0].Message, "PrivateKey") {
		t.Fatal(faults)
	}
	hidden := Collect(Picture{Host: []Fact{{ID: "wireguard", Status: "failed", Detail: "BEGIN PRIVATE KEY\nPrivateKey = secret"}}})
	if len(hidden) != 1 || strings.Contains(hidden[0].Message, "BEGIN") || strings.Contains(hidden[0].Message, "PrivateKey") {
		t.Fatal(hidden)
	}
}
