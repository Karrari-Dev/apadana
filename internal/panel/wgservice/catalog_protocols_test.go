package wgservice

import "testing"

func TestShopProtocolsStayInsideTheResellerList(t *testing.T) {
	got := shopProtocols([]string{"wireguard", "l2tp"}, []string{"openvpn", "wireguard", "l2tp_ipsec"})
	if len(got) != 2 || got[0] != "wireguard" || got[1] != "l2tp" {
		t.Fatalf("shop protocols = %v", got)
	}
	if len(shopProtocols([]string{"openvpn"}, nil)) != 1 {
		t.Fatal("missing node protocols dropped the shop protocol")
	}
	if len(shopProtocols(nil, []string{"wireguard"})) != 0 {
		t.Fatal("empty shop list kept a node protocol")
	}
}
