package openvpn

import (
	"strings"
	"testing"
)

func TestSpeedTargetRefusesTheWireGuardPool(t *testing.T) {
	rate := int64(64)
	token, tokenOK := classToken("10.77.44.2")
	octet, octetOK := addressOctet("10.77.44.2")
	wide, wideOK := classToken("10.77.44.10")
	if err := validSpeedTarget("ovtnspd0", "10.77.44.2", &rate); err != nil || !tokenOK || token != "2c02" || !octetOK || octet != 0x2c02 || !wideOK || wide != "2c0a" || burstFor(8) != 1600 || burstFor(2000) != 2500 {
		t.Fatal("a private tunnel address was refused")
	}
	for _, address := range []string{"10.66.10.2", "10.77.0.1", "10.77.0.0", "10.77.255.255", "0.0.0.0"} {
		if validSpeedTarget("ovtnspd0", address, &rate) == nil {
			t.Fatal("a reserved address was accepted")
		}
	}
	if validSpeedTarget("apdwg0", "10.77.44.2", &rate) == nil || validSpeedTarget("ovtnspd0", "10.77.44.2", nil) != nil {
		t.Fatal("the wireguard device was accepted")
	}
	huge := int64(100000001)
	if validSpeedTarget("ovtnspd0", "10.77.44.2", &huge) == nil {
		t.Fatal("a speed above the panel cap was accepted")
	}

	body := "" +
		"HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Bytes Received,Bytes Sent,Client ID\n" +
		"CLIENT_LIST," + usageClient + ",203.0.113.5:9,10.77.44.2,1,2,10\n" +
		"CLIENT_LIST," + usageClient + ",203.0.113.6:9,10.77.44.3,3,4,11\n" +
		"END\n"
	peers, err := parseStatusPeers(body)
	if err != nil || len(peers) != 2 || peers[0].address != "10.77.44.2" || peers[1].address != "10.77.44.3" || peers[0].name != usageClient {
		t.Fatal("each device address was not kept")
	}
	repeated := body + "CLIENT_LIST," + usageClient + ",203.0.113.7:9,10.77.44.2,5,6,12\n"
	if _, err = parseStatusPeers(repeated); err == nil || strings.Contains(err.Error(), "10.77.44.2") || strings.Contains(err.Error(), "203.0.113") {
		t.Fatal("a repeated address exposed the status")
	}
}
