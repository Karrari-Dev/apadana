package wgipc

import (
	"bytes"
	"context"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
)

func TestPartialMarkerReachesTheLocalNode(t *testing.T) {
	name := "11111111-1111-4111-8111-111111111111"
	var openvpnPartial, ocservPartial []bool
	server := &Server{
		openVPN: func(_ context.Context, _ []OpenVPNLimit, partial bool) error {
			openvpnPartial = append(openvpnPartial, partial)
			return nil
		},
		ocserv: func(_ context.Context, _ []OcservLimit, partial bool) error {
			ocservPartial = append(ocservPartial, partial)
			return nil
		},
	}
	for _, partial := range []bool{true, false} {
		raw, err := encode(frame{Version: 2, Kind: "openvpn_limit", ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Nonce: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", OpenVPN: []OpenVPNLimit{{Name: name, Now: 5}}, Partial: partial})
		if err != nil || bytes.Contains(raw, []byte(`"partial"`)) != partial {
			t.Fatalf("openvpn frame partial=%v encoded wrong: %s", partial, raw)
		}
		got, err := decode(raw)
		if err != nil || got.Partial != partial {
			t.Fatalf("openvpn frame partial=%v did not round-trip", partial)
		}
		if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &got, &frame{}); err != nil {
			t.Fatal(err)
		}
		raw, err = encode(frame{Version: 2, Kind: "ocserv_limit", ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab", Nonce: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc", Ocserv: []OcservLimit{{Name: "alice", Now: 5}}, Partial: partial})
		if err != nil {
			t.Fatal(err)
		}
		got, err = decode(raw)
		if err != nil || got.Partial != partial {
			t.Fatalf("ocserv frame partial=%v did not round-trip", partial)
		}
		if err = server.execute(context.Background(), wireguardexec.VerifiedCaller{}, &got, &frame{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(openvpnPartial) != 2 || !openvpnPartial[0] || openvpnPartial[1] || len(ocservPartial) != 2 || !ocservPartial[0] || ocservPartial[1] {
		t.Fatalf("partial marker lost: openvpn=%v ocserv=%v", openvpnPartial, ocservPartial)
	}
}
