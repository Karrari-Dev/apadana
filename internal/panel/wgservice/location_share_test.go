package wgservice

import "testing"

func TestSelectedLocationKeepsEveryConnection(t *testing.T) {
	order := orderedNodeIDs([]string{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if len(order) != 2 || order[0] != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
		t.Fatal("panel location is not first")
	}
	s := &Service{interfaces: map[string]string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa": "iface"}}
	if s.wireShare(order[0], order, 5) != 5 || s.wireShare(order[1], order, 5) != 0 {
		t.Fatal("a selected panel location lost its connections")
	}
	if s.wireShare(order[0], []string{order[1]}, 5) != 0 || s.wireShare(order[0], nil, 1) != 0 {
		t.Fatal("an unselected location kept connections")
	}
}
