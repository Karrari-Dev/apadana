package install

import (
	"bytes"
	"testing"
)

func TestInstallNetworkStateRejectsTampering(t *testing.T) {
	var seed [32]byte
	seed[0] = 1
	n := networkState{Version: 1, NodeID: "11111111-1111-4111-8111-111111111111", InterfaceID: "22222222-2222-4222-8222-222222222222", BootID: "33333333-3333-4333-8333-333333333333", Phase: "planned", RequestHash: hexBytes(make([]byte, 32))}
	raw, e := sealNetworkState(n, seed)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := openNetworkState(raw, seed); e != nil || got.NodeID != n.NodeID {
		t.Fatal("round trip")
	}
	raw = bytes.Replace(raw, []byte(`"signature":"`), []byte(`"signature":"A`), 1)
	if _, e = openNetworkState(raw, seed); e == nil {
		t.Fatal("tampered state accepted")
	}
}
func TestInstallNATPlanIsTypedAndScoped(t *testing.T) {
	r := syntheticRequest()
	n := natProgram(r.WireGuard, "apdn_0011223344556677", "owner:0011223344556677")
	if bytes.Contains(n, []byte("flush ruleset")) || !bytes.Contains(n, []byte("iifname \"apdwg0\"")) {
		t.Fatal("unscoped NAT")
	}
}
