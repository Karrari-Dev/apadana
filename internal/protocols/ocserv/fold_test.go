package ocserv

import (
	"os"
	"testing"
	"time"
)

func TestEndedSessionsFoldIntoOneRowWithoutLosingOrRepeatingBytes(t *testing.T) {
	endedSessions.Lock()
	endedSessions.seen = map[string]map[string]time.Time{}
	endedSessions.Unlock()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	seq := map[string]int64{"alice": 4, "bob": 2}
	rows := []usageRow{
		{name: "alice", id: "11", upload: 10, download: 100},
		{name: "alice", id: "12", upload: 20, download: 200},
		{name: "alice", id: "13", upload: 5, download: 50},
		{name: "bob", id: "21", upload: 7, download: 70},
	}
	if err := saveUsage(dir, seq, rows); err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	live := []usageRow{{name: "alice", id: "13", upload: 5, download: 50}}
	if err := foldEnded(dir, "alice", live, t0); err != nil {
		t.Fatal(err)
	}

	if _, err := commitUsage(dir, "alice", []usageRow{{name: "alice", id: "12", upload: 25, download: 260}}); err != nil {
		t.Fatal(err)
	}
	if err := foldEnded(dir, "alice", live, t0.Add(foldGrace-time.Second)); err != nil {
		t.Fatal(err)
	}
	if s, _, _ := recordedSample(dir, "alice"); s.UploadBytes != 40 || s.DownloadBytes != 410 {
		t.Fatalf("before fold %+v", s)
	}

	live = append(live, usageRow{name: "alice", id: "14", upload: 1, download: 1})
	if _, err := commitUsage(dir, "alice", live); err != nil {
		t.Fatal(err)
	}
	if err := foldEnded(dir, "alice", live, t0.Add(foldGrace)); err != nil {
		t.Fatal(err)
	}
	s, ok, err := recordedSample(dir, "alice")
	if err != nil || !ok || s.UploadBytes != 41 || s.DownloadBytes != 411 {
		t.Fatalf("after fold %+v %v %v", s, ok, err)
	}
	got, back, err := loadUsage(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, row := range back {
		if row.name != "alice" {
			continue
		}
		n++
		if row.id == foldID && (row.upload != 35 || row.download != 360) {
			t.Fatalf("fold row %+v", row)
		}
		if row.id == "11" || row.id == "12" {
			t.Fatalf("ended row %s kept", row.id)
		}
	}
	if n != 3 || got["alice"] <= 5 {
		t.Fatalf("alice rows %d seq %d", n, got["alice"])
	}
	if b, _, _ := recordedSample(dir, "bob"); b.UploadBytes != 7 || b.DownloadBytes != 70 || got["bob"] != 2 {
		t.Fatal("other login changed")
	}

	live[1].upload, live[1].download = 3, 9
	if s, err = commitUsage(dir, "alice", live); err != nil || s.UploadBytes != 43 || s.DownloadBytes != 419 {
		t.Fatalf("live after fold %+v %v", s, err)
	}
}
