//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pendingCiscoUsers = `[
 {"ID": 11, "Username": "mfhold1", "State": "connected", "IPv4": "10.75.0.11", "Device": "vpns0", "Connected at": "2026-12-11 15:18"},
 {"ID": 12, "Username": "mfhold1", "State": "connected", "IPv4": "10.75.0.12", "Device": "vpns1", "Connected at": "2026-12-11 15:18"}
]`

const holderStatus = "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n" +
	"CLIENT_LIST,mfhold1,1.2.3.4:5000,10.74.0.27,,100,200,2026-12-11 15:18:38,1796930318,mfhold1,7,0,AES-256-GCM\n" +
	"END\n"

func ciscoRig(t *testing.T, users string, seated ...string) *syncRig {
	t.Helper()
	r := newSyncRig(t, "")
	script := "#!/bin/sh\ncat <<'JSON'\n" + users + "\nJSON\n"
	if err := os.WriteFile(filepath.Join(r.root, "bin", "occtl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(stateDir, "ocserv", "live", "mfhold1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, id := range seated {
		if err := os.WriteFile(filepath.Join(dir, id), []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func reportedCisco(t *testing.T) []liveReport {
	t.Helper()
	rows, ok := readCiscoLive(nil)
	if !ok {
		t.Fatal("anyconnect live read failed")
	}
	return rows
}

func elsewhereFrom(rows []liveReport, name string) int {
	n := 0
	for _, row := range rows {
		if row.Username == name {
			n++
		}
	}
	return n
}

func killLines(t *testing.T, r *syncRig) []string {
	t.Helper()
	body, _ := os.ReadFile(filepath.Join(r.root, "exec.log"))
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "openvpn-mgmt ") && strings.Contains(line, "kill") {
			out = append(out, line)
		}
	}
	return out
}

func TestAnAnyConnectSessionStillInItsConnectScriptIsNotReportedLive(t *testing.T) {
	ciscoRig(t, pendingCiscoUsers)
	if rows := reportedCisco(t); len(rows) != 0 {
		t.Fatalf("unseated anyconnect sessions reported live: %+v", rows)
	}
}

func TestOnlyTheSeatedAnyConnectSessionIsReportedLive(t *testing.T) {
	ciscoRig(t, pendingCiscoUsers, "11")
	rows := reportedCisco(t)
	if len(rows) != 1 || rows[0].SessionID != "11" || rows[0].Username != "mfhold1" {
		t.Fatalf("reported %+v, want only seated session 11", rows)
	}
}

func TestTheHeartbeatLiveListSkipsAnUnseatedAnyConnectSession(t *testing.T) {
	r := ciscoRig(t, pendingCiscoUsers, "12")
	rows, _, _ := collectLiveWith(r.cfg, nil)
	n := 0
	for _, row := range rows {
		if row.Protocol == "anyconnect" {
			n++
			if row.SessionID != "12" {
				t.Fatalf("reported unseated session %+v", row)
			}
		}
	}
	if n != 1 {
		t.Fatalf("anyconnect rows %d, want 1", n)
	}
}

func TestARefusedAnyConnectAttemptOnAnotherNodeKeepsTheOpenVPNHolder(t *testing.T) {
	r := ciscoRig(t, pendingCiscoUsers)
	elsewhere := elsewhereFrom(reportedCisco(t), "mfhold1")
	if err := os.WriteFile(filepath.Join(stateDir, "openvpn", "status.log"), []byte(holderStatus), 0o600); err != nil {
		t.Fatal(err)
	}
	trimAccount(context.Background(), desiredAccount{Username: "mfhold1", Open: true, MaxConnections: 1, ConnectionMode: "strict", SessionsElsewhere: elsewhere})
	if kills := killLines(t, r); len(kills) != 0 {
		t.Fatalf("holder killed for an unseated attempt elsewhere (elsewhere=%d): %v", elsewhere, kills)
	}
}

func TestASeatedSessionElsewhereStillTrimsTheLocalExtra(t *testing.T) {
	r := ciscoRig(t, pendingCiscoUsers, "11")
	elsewhere := elsewhereFrom(reportedCisco(t), "mfhold1")
	if elsewhere != 1 {
		t.Fatalf("elsewhere %d, want 1", elsewhere)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "openvpn", "status.log"), []byte(holderStatus), 0o600); err != nil {
		t.Fatal(err)
	}
	trimAccount(context.Background(), desiredAccount{Username: "mfhold1", Open: true, MaxConnections: 1, ConnectionMode: "strict", SessionsElsewhere: elsewhere})
	if kills := killLines(t, r); len(kills) != 1 {
		t.Fatalf("kills %v, want one for the over-cap local session", kills)
	}
}

func TestTrimKeepsTheOldestLocalSeatsWithinRoom(t *testing.T) {
	seats := []seat{{Protocol: "anyconnect", ID: "22", Connected: 200}, {Protocol: "anyconnect", ID: "21", Connected: 100}}
	extras := overflowSeats("strict", 1, seats)
	if len(extras) != 1 || extras[0].ID != "22" {
		t.Fatalf("extras %+v, want only the newer seat 22", extras)
	}
}

func TestSeatedCiscoReportsTheSecondFromItsSeatMarker(t *testing.T) {
	ciscoRig(t, pendingCiscoUsers, "11")
	marker := filepath.Join(stateDir, "ocserv", "live", "mfhold1", "11")
	want := time.Unix(1780000037, 0)
	if err := os.Chtimes(marker, want, want); err != nil {
		t.Fatal(err)
	}
	rows := reportedCisco(t)
	if len(rows) != 1 || rows[0].Connected != want.Unix() {
		t.Fatalf("reported %+v, want the seat marker timestamp %d", rows, want.Unix())
	}
}
