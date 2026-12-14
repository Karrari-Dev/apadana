package l2tp

import (
	"os"
	"testing"
)

func TestReusedPidAfterAPanelRestartIsANewCall(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "restartpid"
	pass := func(calls []usageRow, wantUp, wantDown int64, what string) {
		t.Helper()
		rows, err := loadUsage(dir)
		if err != nil {
			t.Fatalf("%s: load %v", what, err)
		}
		up, down, next, err := projectCalls(rows, name, calls)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if up != wantUp || down != wantDown {
			t.Fatalf("%s: %d/%d, want %d/%d", what, up, down, wantUp, wantDown)
		}
		if _, err = storeUsage(dir, name, rows, next); err != nil {
			t.Fatalf("%s: store %v", what, err)
		}
	}
	pass([]usageRow{{name: name, id: "4242", upload: 1000, download: 9000, life: "100-b"}}, 1000, 9000, "first call")
	if err := os.MkdirAll(dir+"/final/"+name, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/final/"+name+"/4242", []byte("4242 1100 9100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := absorbL2TPFinal(dir, name); err != nil {
		t.Fatal(err)
	}
	pass(nil, 1100, 9100, "first call ended with its final")
	restartPanel()
	pass([]usageRow{{name: name, id: "4242", upload: 300, download: 700, life: "200-b"}}, 1400, 9800, "new pppd with the same pid after a restart")
	restartPanel()
	pass([]usageRow{{name: name, id: "4242", upload: 1500, download: 9900, life: "200-b"}}, 2600, 19000, "same new call after another restart")
}

func TestUsageRowsKeepTheirCallLife(t *testing.T) {
	body := []byte("ada 0 5 6 2\nada 4242 1 2 2 1361881-c3bbc1fa-665f-4a1e-a2ab-6fec6ef51995\n")
	rows, err := parseUsage(body)
	if err != nil || len(rows) != 2 || rows[0].life != "" || rows[1].life != "1361881-c3bbc1fa-665f-4a1e-a2ab-6fec6ef51995" {
		t.Fatalf("parse %v %+v", err, rows)
	}
	dir := t.TempDir()
	if err = saveUsage(dir, rows); err != nil {
		t.Fatal(err)
	}
	if stored, _ := os.ReadFile(dir + "/usage"); string(stored) != string(body) {
		t.Fatalf("saved %q", stored)
	}
	for _, bad := range []string{"ada 4242 1 2 2 x\n", "ada 4242 1 2 2 0-a\n", "ada 4242 1 2 2 1 2\n", "ada 4242 1 2 2 \n"} {
		if _, err = parseUsage([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
