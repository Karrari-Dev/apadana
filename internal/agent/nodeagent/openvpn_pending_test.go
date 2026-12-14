package nodeagent

import "testing"

func TestOpenVPNClientStillWaitingForLoginIsNotALiveSession(t *testing.T) {
	body := "TITLE,OpenVPN\nHEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n" +
		"CLIENT_LIST,q67user,203.0.113.11:53436,,,2212,1973,2026-12-08 04:46:43,1796705203,UNDEF,78,1,AES-256-GCM\n" +
		"CLIENT_LIST,q67user,203.0.113.10:57177,10.77.50.3,,5000,6000,2026-12-08 04:46:05,1796705165,q67user,77,0,AES-256-GCM\n"
	rows := openVPNLive(body)
	if len(rows) != 1 || rows[0].SessionID != "10x77x50x3" {
		t.Fatalf("%+v", rows)
	}
}
