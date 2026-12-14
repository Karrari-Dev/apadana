//go:build linux

package localnode

import (
	"testing"
	"time"
)

func TestCiscoSessionsCarryAddressBytesAndStart(t *testing.T) {
	body := []byte(`[{"ID": 28389, "Username": "alice", "IPv4": "10.77.31.5", "RX": "6979", "TX": "19799", "Connected at": "2026-12-07 15:31"}, {"ID": 0, "Username": "bob"}, {"ID": 7, "Username": "(none)"}]`)
	rows, ok := parseCiscoSessions(body, time.UTC)
	if !ok || len(rows) != 1 {
		t.Fatal("occtl users were not read")
	}
	row := rows[0]
	want := time.Date(2026, 12, 7, 15, 31, 0, 0, time.UTC).Unix()
	if row.Protocol != "anyconnect" || row.ID != "28389" || row.Subject != "alice" || row.IP != "10.77.31.5" || row.Up != 6979 || row.Down != 19799 || row.Connected != want {
		t.Fatal("occtl user fields were not kept")
	}
	if _, ok = parseCiscoSessions([]byte("not json"), time.UTC); ok {
		t.Fatal("broken occtl output was accepted")
	}
	if rows, ok = parseCiscoSessions(nil, time.UTC); !ok || len(rows) != 0 {
		t.Fatal("empty occtl output was not an empty list")
	}
}
