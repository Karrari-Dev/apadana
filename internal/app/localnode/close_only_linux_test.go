package localnode

import (
	"testing"

	"apadana.local/apadana/internal/agent/wgipc"
)

func TestShopCloseLeavesSpeedsAlone(t *testing.T) {
	rate := int64(4096)
	if !closeOnlyOpenVPN([]wgipc.OpenVPNLimit{{Name: "a", Deadline: 1, Now: 2}, {Name: "b", Deadline: 1, Now: 2}}) {
		t.Fatal("shop close applied speeds")
	}
	if !closeOnlyOcserv([]wgipc.OcservLimit{{Name: "a", Deadline: 1, Now: 2}}) {
		t.Fatal("shop close applied ocserv speeds")
	}
	if closeOnlyOpenVPN([]wgipc.OpenVPNLimit{{Name: "a", Deadline: 1, Now: 2}, {Name: "b", Speed: &rate, Now: 2}}) {
		t.Fatal("full decision skipped speeds")
	}
	if closeOnlyOcserv([]wgipc.OcservLimit{{Name: "a", Deadline: 9, Now: 2}}) || closeOnlyOcserv(nil) || closeOnlyOpenVPN(nil) {
		t.Fatal("live or empty decision skipped speeds")
	}
}
