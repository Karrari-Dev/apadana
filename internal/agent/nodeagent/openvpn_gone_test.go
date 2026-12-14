package nodeagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goneStatus = "TITLE,x\nHEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n" +
	"CLIENT_LIST,alice,1.2.3.4:1,10.77.50.2,,1,2,x,100,alice,5,0\n" +
	"CLIENT_LIST,alice,1.2.3.4:2,10.77.50.3,,1,2,x,200,alice,6,1\n" +
	"CLIENT_LIST,bob,1.2.3.5:1,10.77.50.4,,1,2,x,300,bob,7,2\nEND\n"

func TestKickedOpenVPNSessionStopsCountingBeforeTheStatusRefresh(t *testing.T) {
	gone := t.TempDir()
	if err := os.WriteFile(filepath.Join(gone, "10x77x50x2"), []byte("100\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gone, "10x77x50x3"), []byte("150\n"), 0600); err != nil {
		t.Fatal(err)
	}
	body := dropGoneOpenVPN(goneStatus, gone, time.Now())
	if strings.Contains(body, "10.77.50.2,") || !strings.Contains(body, "10.77.50.3,") || !strings.Contains(body, "bob") {
		t.Fatal("kicked session still listed, or a new session on a reused address was hidden", body)
	}
	if rows := openVPNLive(body); len(rows) != 2 {
		t.Fatal("parsed rows", rows)
	}
	later := time.Now().Add(3 * time.Minute)
	_ = dropGoneOpenVPN(strings.ReplaceAll(goneStatus, "10.77.50.2,", "10.77.50.9,"), gone, later)
	if _, err := os.Stat(filepath.Join(gone, "10x77x50x2")); !os.IsNotExist(err) {
		t.Fatal("tombstone of a session no longer listed was kept")
	}
	if _, err := os.Stat(filepath.Join(gone, "10x77x50x3")); !os.IsNotExist(err) {
		t.Fatal("tombstone that matches nothing was kept")
	}
}

func TestOpenVPNKilledFindsTheSessionByEveryKillForm(t *testing.T) {
	if got := openVPNKilled(goneStatus, "6", ""); len(got) != 1 || got[0].Token != "10x77x50x3" || got[0].Since != "200" || got[0].Username != "alice" {
		t.Fatal(got)
	}
	if got := openVPNKilled(goneStatus, "10x77x50x4", ""); len(got) != 1 || got[0].Username != "bob" {
		t.Fatal(got)
	}
	if got := openVPNKilled(goneStatus, "", "alice"); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestOpenVPNCountScriptSkipsKickedSessions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "status.log"), []byte(goneStatus), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "gone"), 0700); err != nil {
		t.Fatal(err)
	}
	script := "set -eu\nwho=alice\n" + strings.ReplaceAll(openVPNLiveCount, "/var/lib/apadana/node/openvpn", dir) + "echo $counted\n"
	count := func() string {
		t.Helper()
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	if got := count(); got != "2" {
		t.Fatal("before kick", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "gone", "10x77x50x2"), []byte("100\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != "1" {
		t.Fatal("kicked session still counted", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "gone", "10x77x50x3"), []byte("150\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != "1" {
		t.Fatal("a new session on a reused address was not counted", got)
	}
}

func TestOpenVPNCountScriptSkipsPendingLoginsWithoutAddress(t *testing.T) {
	dir := t.TempDir()
	status := "TITLE,OpenVPN 2.5.11\nTIME,2026-12-08 21:02:34,1796763754\n" +
		"HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n" +
		"CLIENT_LIST,alice,198.51.100.7:57436,,,2218,1972,2026-12-08 21:02:32,1796763752,UNDEF,2067,27,AES-256-GCM\n" +
		"CLIENT_LIST,alice,198.51.100.7:47719,,,2219,2022,2026-12-08 21:02:29,1796763749,UNDEF,2065,16,AES-256-GCM\n" +
		"CLIENT_LIST,alice,198.51.100.7:40000,10.74.0.9,,4790,3518,2026-12-08 20:57:01,1796763421,alice,1254,0,AES-256-GCM\n" +
		"END\n"
	if err := os.WriteFile(filepath.Join(dir, "status.log"), []byte(status), 0600); err != nil {
		t.Fatal(err)
	}
	script := "set -eu\nwho=alice\n" + strings.ReplaceAll(openVPNLiveCount, "/var/lib/apadana/node/openvpn", dir) + "echo $counted\n"
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	if got := strings.TrimSpace(string(out)); got != "1" {
		t.Fatal("pending logins without an address counted", got)
	}
}
