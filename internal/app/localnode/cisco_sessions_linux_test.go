//go:build linux

package localnode

import (
	"os"
	"path/filepath"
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

func TestCiscoSessionUsesSecondPrecisionForSubscriptionPresence(t *testing.T) {
	root := t.TempDir()
	body := []byte(`[
		{"ID":17,"Username":"alice","Connected at":"2026-12-07 15:31"},
		{"ID":18,"Username":"alice","Connected at":"2026-12-07 15:31","raw_connected_at":1796657490}
	]`)
	rows, ok := parseCiscoSessions(body, time.UTC)
	if !ok || len(rows) != 2 {
		t.Fatal("occtl sessions were not parsed")
	}
	accountCreated := time.Date(2026, 12, 7, 15, 31, 20, 0, time.UTC)
	started := accountCreated.Add(5 * time.Second)
	if err := os.Mkdir(filepath.Join(root, "alice"), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "alice", "17")
	if err := os.WriteFile(marker, []byte("17\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(marker, started, started); err != nil {
		t.Fatal(err)
	}
	stampCiscoSessions(rows, root)
	if rows[0].Connected != started.Unix() || rows[0].Connected <= accountCreated.Unix() {
		t.Fatalf("ocserv rounded minute masked the start of the new account: %d", rows[0].Connected)
	}
	if rows[1].Connected != 1796657490 {
		t.Fatalf("missing marker replaced the exact daemon time: %d", rows[1].Connected)
	}
}
