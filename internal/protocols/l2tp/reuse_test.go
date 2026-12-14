package l2tp

import (
	"testing"
	"time"
)

func TestReusedPidIsCountedAsANewCall(t *testing.T) {
	name := "reusepid"
	rows := []usageRow{{name: "bob", id: "4242", upload: 7, download: 70, seq: 2}}
	pass := func(calls []usageRow, wantUp, wantDown int64, what string) {
		t.Helper()
		up, down, next, err := projectCalls(rows, name, calls)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if up != wantUp || down != wantDown {
			t.Fatalf("%s: %d/%d, want %d/%d", what, up, down, wantUp, wantDown)
		}
		rows = next
	}
	setRow := func(id string, upload, download int64) {
		for i := range rows {
			if rows[i].name == name && rows[i].id == id {
				rows[i].upload, rows[i].download = max(rows[i].upload, upload), max(rows[i].download, download)
				return
			}
		}
		t.Fatalf("no row %s", id)
	}
	pass([]usageRow{{name: name, id: "4242", upload: 600, download: 6000, life: "100-b"}}, 600, 6000, "first call")
	pass([]usageRow{{name: name, id: "4242", upload: 1000, download: 9000, life: "100-b"}}, 1000, 9000, "first call grew")
	setRow("4242", 1100, 9100)
	pass(nil, 1100, 9100, "first call ended with its final")
	pass([]usageRow{{name: name, id: "4242", upload: 300, download: 700, life: "200-b"}}, 1400, 9800, "new pppd with the same pid")
	pass([]usageRow{{name: name, id: "4242", upload: 300, download: 700, life: "200-b"}}, 1400, 9800, "same reading again")
	pass([]usageRow{{name: name, id: "4242", upload: 1500, download: 9900, life: "200-b"}}, 2600, 19000, "new call passed the old one")
	setRow("4242", 1600, 10000)
	pass([]usageRow{{name: name, id: "4242", upload: 1550, download: 9950, life: "200-b"}}, 2700, 19100, "reading taken before its own final")
	endedCalls.Lock()
	delete(endedCalls.seen, name)
	endedCalls.Unlock()
	t0 := time.Unix(1800000000, 0)
	var err error
	if rows, err = foldEnded(rows, name, nil, t0); err != nil {
		t.Fatal(err)
	}
	if rows, err = foldEnded(rows, name, nil, t0.Add(foldGrace)); err != nil {
		t.Fatal(err)
	}
	if up, down, n := totals(rows, name); up != 2700 || down != 19100 || n != 1 {
		t.Fatalf("after the fold %d/%d rows %d, want 2700/19100 in one row", up, down, n)
	}
	if up, down, n := totals(rows, "bob"); up != 7 || down != 70 || n != 1 {
		t.Fatalf("other login changed %d/%d rows %d", up, down, n)
	}
}

func TestSameCallKeepsOneRow(t *testing.T) {
	name := "samecall"
	var rows []usageRow
	for i, reading := range [][2]int64{{10, 20}, {15, 30}, {15, 30}, {40, 90}} {
		up, down, next, err := projectCalls(rows, name, []usageRow{{name: name, id: "77", upload: reading[0], download: reading[1], life: "5-b"}})
		if err != nil || up != reading[0] || down != reading[1] {
			t.Fatalf("reading %d: %d/%d %v", i, up, down, err)
		}
		rows = next
	}
	if _, _, n := totals(rows, name); n != 1 {
		t.Fatalf("one call kept %d rows", n)
	}
}
