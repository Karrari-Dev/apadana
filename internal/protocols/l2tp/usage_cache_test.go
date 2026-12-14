package l2tp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSavedUsageIsReadWithoutParsingAgain(t *testing.T) {
	dir := t.TempDir()
	rows := []usageRow{{name: "alice", id: "3", upload: 10, download: 20, seq: 2}}
	if err := saveUsage(dir, rows); err != nil {
		t.Fatal(err)
	}
	rows[0].upload = 999
	got, err := loadUsage(dir)
	if err != nil || len(got) != 1 || got[0].upload != 10 {
		t.Fatalf("cached save %v %v", got, err)
	}
	got[0].upload = 5
	again, err := loadUsage(dir)
	if err != nil || again[0].upload != 10 {
		t.Fatal("cache shared with the caller")
	}
	if err = os.WriteFile(filepath.Join(dir, "x"), []byte("alice 3 50 60 4\nbob 1 1 1 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "x"), filepath.Join(dir, "usage")); err != nil {
		t.Fatal(err)
	}
	got, err = loadUsage(dir)
	if err != nil || len(got) != 2 || got[0].upload != 50 {
		t.Fatalf("replaced file not read %v %v", got, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "usage.tmp")); !os.IsNotExist(err) {
		t.Fatal("temporary file left")
	}
}

func TestUnchangedUsageIsNotWrittenAgain(t *testing.T) {
	dir := t.TempDir()
	rows := []usageRow{{name: "alice", id: "3", upload: 10, download: 20, seq: 2}, {name: "bob", id: "1", seq: 5}}
	if err := saveUsage(dir, rows); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "usage")
	before, _ := os.Stat(path)
	sample, err := storeUsage(dir, "alice", rows, append([]usageRow(nil), rows...))
	if err != nil || sample.Sequence != 2 || sample.UploadBytes != 10 {
		t.Fatalf("unchanged %+v %v", sample, err)
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("unchanged usage rewritten")
	}
	next := append([]usageRow(nil), rows...)
	next[0].upload = 11
	sample, err = storeUsage(dir, "alice", rows, next)
	if err != nil || sample.Sequence != 3 || sample.UploadBytes != 11 {
		t.Fatalf("changed %+v %v", sample, err)
	}
	got, err := loadUsage(dir)
	if err != nil || got[0].upload != 11 || got[0].seq != 3 || got[1].seq != 5 {
		t.Fatalf("changed usage %v %v", got, err)
	}
	sample, err = storeUsage(dir, "carol", got, append([]usageRow(nil), got...))
	if err != nil || sample.Sequence != 1 {
		t.Fatalf("new name %+v %v", sample, err)
	}
	if got, _ = loadUsage(dir); len(got) != 3 || got[2].name != "carol" {
		t.Fatalf("new name not stored %v", got)
	}
}
