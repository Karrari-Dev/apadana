package openvpn

import (
	"fmt"
	"strings"
	"testing"
)

func TestLiveSessionsKeepEachDevice(t *testing.T) {
	const header = "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n"
	const name = "11111111-1111-4111-8111-111111111111"
	body := header +
		"CLIENT_LIST," + name + ",127.0.0.1:4000,10.77.21.2,,3,4,stamp,1700000000," + name + ",0,0\n" +
		"CLIENT_LIST," + name + ",127.0.0.2:4001,10.77.21.3,,5,6,stamp,1700000001," + name + ",1,1\n" +
		"ROUTING_TABLE," + name + ",10.77.21.2,,1700000000,1700000000\nEND\n"
	rows, err := parseLiveSessions(body)
	if err != nil || len(rows) != 2 || rows[0].Name != name || rows[1].Name != name || rows[0].ClientID != "0" || rows[1].ClientID != "1" || rows[0].ClientID == rows[1].ClientID {
		t.Fatal("two devices of one account were not two rows")
	}
	if rows[0].Upload != 3 || rows[0].Download != 4 || rows[1].Upload != 5 || rows[1].Download != 6 || rows[0].Connected != 1700000000 || rows[1].Connected != 1700000001 {
		t.Fatal("session counters")
	}
	if rows[0].RealHost != "127.0.0.1" || rows[1].RealHost != "127.0.0.2" || fmt.Sprint(rows[0]) != "openvpn.Session[REDACTED]" {
		t.Fatal("session address")
	}
	if _, err = parseLiveSessions(header + "END\n"); err != nil {
		t.Fatal("an idle service invented a session")
	}
	if _, err = parseLiveSessions(body + "CLIENT_LIST," + name + ",127.0.0.1:4002,10.77.21.4,,1,1,stamp,1700000002," + name + ",0,2\n"); err == nil {
		t.Fatal("a repeated device was accepted")
	}
	if _, err = parseLiveSessions("CLIENT_LIST," + name + ",127.0.0.1:4000,10.77.21.2,,1,1,stamp,1700000000," + name + ",0,0\n"); err == nil {
		t.Fatal("a list without its header was accepted")
	}
	if _, err = parseLiveSessions(strings.Replace(header, "Client ID,", "", 1) + "END\n"); err == nil {
		t.Fatal("a list without a device id was accepted")
	}
	var many strings.Builder
	many.WriteString(header)
	for i := 0; i < maxLiveSessions; i++ {
		fmt.Fprintf(&many, "CLIENT_LIST,%s,127.0.0.1:4000,10.77.21.2,,1,1,stamp,1700000000,%s,%d,0\n", name, name, i)
	}
	if rows, err = parseLiveSessions(many.String()); err != nil || len(rows) != maxLiveSessions {
		t.Fatal("the device cap rejected a full list")
	}
	fmt.Fprintf(&many, "CLIENT_LIST,%s,127.0.0.1:4000,10.77.21.2,,1,1,stamp,1700000000,%s,%d,0\n", name, name, maxLiveSessions)
	if _, err = parseLiveSessions(many.String()); err == nil {
		t.Fatal("the device cap was ignored")
	}
}
