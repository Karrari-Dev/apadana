package ocserv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSavedUsageIsReadWithoutParsingAgain(t *testing.T) {
	dir := t.TempDir()
	rows := []usageRow{{name: "alice", id: "3", upload: 10, download: 20}, {name: "bob", id: "4", upload: 1, download: 2}}
	if err := saveUsage(dir, map[string]int64{"alice": 2, "bob": 1}, rows); err != nil {
		t.Fatal(err)
	}
	rows[0].upload = 999
	seq, got, err := loadUsage(dir)
	if err != nil || len(got) != 2 || got[0].upload != 10 || seq["alice"] != 2 {
		t.Fatalf("cached save %v %v %v", seq, got, err)
	}
	got[1].upload = 777
	body, err := os.ReadFile(filepath.Join(dir, "usage"))
	if err != nil {
		t.Fatal(err)
	}
	fseq, frows, err := parseUsage(body)
	if err != nil || len(frows) != 2 || frows[0].upload != 10 || frows[1].upload != 1 || fseq["bob"] != 1 {
		t.Fatalf("file %v %v %v", fseq, frows, err)
	}
	up, down, err := projectUsage(dir, "bob", nil)
	if err != nil || up != 1 || down != 2 {
		t.Fatalf("project %d %d %v", up, down, err)
	}
	other := "1\nseq alice 7\nid alice 3 50 60\n"
	if err = os.WriteFile(filepath.Join(dir, "x"), []byte(other), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "x"), filepath.Join(dir, "usage")); err != nil {
		t.Fatal(err)
	}
	seq, got, err = loadUsage(dir)
	if err != nil || len(got) != 1 || got[0].upload != 50 || seq["alice"] != 7 {
		t.Fatalf("replaced file not read %v %v %v", seq, got, err)
	}
}

func TestUnchangedUsageIsNotWrittenAgain(t *testing.T) {
	dir := t.TempDir()
	rows := []usageRow{{name: "alice", id: "3", upload: 10, download: 20}}
	if err := saveUsage(dir, map[string]int64{"alice": 2}, rows); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "usage")
	before, _ := os.Stat(path)
	sample, err := commitUsage(dir, "alice", []usageRow{{name: "alice", id: "3", upload: 10, download: 20}})
	if err != nil || sample.Sequence != 2 || sample.UploadBytes != 10 {
		t.Fatalf("unchanged %+v %v", sample, err)
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("unchanged usage rewritten")
	}
	sample, err = commitUsage(dir, "alice", []usageRow{{name: "alice", id: "3", upload: 12, download: 20}})
	if err != nil || sample.Sequence != 3 || sample.UploadBytes != 12 {
		t.Fatalf("changed %+v %v", sample, err)
	}
	if seq, got, err := loadUsage(dir); err != nil || seq["alice"] != 3 || got[0].upload != 12 {
		t.Fatalf("changed usage %v %v %v", seq, got, err)
	}
}
