package l2tp

import (
	"testing"
	"time"
)

func totals(rows []usageRow, name string) (int64, int64, int) {
	var up, down int64
	n := 0
	for _, row := range rows {
		if row.name == name {
			up, down, n = up+row.upload, down+row.download, n+1
		}
	}
	return up, down, n
}

func TestEndedCallsFoldIntoOneRowWithoutLosingOrRepeatingBytes(t *testing.T) {
	endedCalls.Lock()
	endedCalls.seen = map[string]map[string]time.Time{}
	endedCalls.Unlock()
	t0 := time.Unix(1800000000, 0)
	rows := []usageRow{
		{name: "alice", id: "1", seq: 3},
		{name: "alice", id: "101", upload: 10, download: 100, seq: 3},
		{name: "alice", id: "102", upload: 20, download: 200, seq: 3},
		{name: "alice", id: "103", upload: 5, download: 50, seq: 3},
		{name: "bob", id: "201", upload: 7, download: 70, seq: 9},
	}
	live := []usageRow{{name: "alice", id: "103", upload: 5, download: 50}}
	out, err := foldEnded(rows, "alice", live, t0)
	if err != nil || len(out) != len(rows) {
		t.Fatalf("first sight folded: %v %d", err, len(out))
	}

	out[2].upload, out[2].download = 25, 260
	out, _ = foldEnded(out, "alice", live, t0.Add(foldGrace-time.Second))
	if _, _, n := totals(out, "alice"); n != 4 {
		t.Fatalf("folded before the grace: %d rows", n)
	}

	live = append(live, usageRow{name: "alice", id: "104", upload: 1, download: 1})
	out = append(out, usageRow{name: "alice", id: "104", upload: 1, download: 1, seq: 3})
	wantUp, wantDown, _ := totals(out, "alice")
	out, err = foldEnded(out, "alice", live, t0.Add(foldGrace))
	if err != nil {
		t.Fatal(err)
	}
	up, down, n := totals(out, "alice")
	if up != wantUp || down != wantDown || n != 3 {
		t.Fatalf("after fold %d/%d rows %d, want %d/%d rows 3 (fold, 103, 104)", up, down, n, wantUp, wantDown)
	}
	var fold usageRow
	for _, row := range out {
		if row.name == "alice" && row.id == foldID {
			fold = row
		}
		if row.name == "alice" && (row.id == "1" || row.id == "101" || row.id == "102") {
			t.Fatalf("ended row %s kept", row.id)
		}
	}
	if fold.upload != 35 || fold.download != 360 || fold.seq != 3 {
		t.Fatalf("fold row %+v", fold)
	}
	if bu, bd, bn := totals(out, "bob"); bu != 7 || bd != 70 || bn != 1 {
		t.Fatal("other login changed")
	}

	live = live[1:]
	out, _ = foldEnded(out, "alice", live, t0.Add(foldGrace+time.Second))
	out, _ = foldEnded(out, "alice", live, t0.Add(2*foldGrace+time.Second))
	up, down, n = totals(out, "alice")
	if up != wantUp || down != wantDown || n != 2 {
		t.Fatalf("second fold %d/%d rows %d", up, down, n)
	}
	body := make([]byte, 0)
	for _, row := range out {
		body = append(body, []byte(row.name+" "+row.id+" 1 1 1\n")...)
	}
	if _, err = parseUsage(body); err != nil {
		t.Fatalf("fold row does not parse: %v", err)
	}
	dir := t.TempDir()
	if err = saveUsage(dir, out); err != nil {
		t.Fatalf("fold row does not save: %v", err)
	}
	back, err := loadUsage(dir)
	if err != nil || len(back) != len(out) {
		t.Fatalf("reload %v %d", err, len(back))
	}
}
