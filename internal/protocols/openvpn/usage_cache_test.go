package openvpn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSavedUsageIsReadWithoutParsingAgain(t *testing.T) {
	dir := t.TempDir()
	if _, err := commitSessionUsage(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "7", 10, 20); err != nil {
		t.Fatal(err)
	}
	if _, err := commitSessionUsage(dir, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "8", 1, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := commitSessionUsage(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "7", 30, 40); err != nil {
		t.Fatal(err)
	}
	parsedUsage.mu.Lock()
	cached := len(parsedUsage.rows)
	parsedUsage.mu.Unlock()
	if cached != 2 {
		t.Fatalf("cache rows %d", cached)
	}
	body, err := os.ReadFile(filepath.Join(dir, "usage"))
	if err != nil {
		t.Fatal(err)
	}
	seq, rows, err := parseUsage(body)
	if err != nil || len(rows) != 2 || seq["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"] != 2 || seq["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"] != 1 {
		t.Fatalf("file %v %v %v", seq, rows, err)
	}
	sample, ok, err := recordedSample(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil || !ok || sample.UploadBytes != 30 || sample.DownloadBytes != 40 || sample.Sequence != 2 {
		t.Fatalf("sample %+v %v %v", sample, ok, err)
	}
	other := "1\nseq aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 5\nuse aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 7 99 100\n"
	if err = os.WriteFile(filepath.Join(dir, "usage.tmp"), []byte(other), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "usage.tmp"), filepath.Join(dir, "usage")); err != nil {
		t.Fatal(err)
	}
	sample, ok, err = recordedSample(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil || !ok || sample.UploadBytes != 99 || sample.Sequence != 5 {
		t.Fatalf("replaced file not read: %+v %v %v", sample, ok, err)
	}
	if _, ok, _ = recordedSample(dir, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"); ok {
		t.Fatal("bob kept from the old cache")
	}
}

func TestSessionRowsAreStoredInOneWrite(t *testing.T) {
	dir := t.TempDir()
	if err := saveUsage(dir, map[string]int64{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa": 2, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb": 7}, []usageRow{{name: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", id: "10", upload: 1, download: 2}, {name: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", id: "11", upload: 3, download: 4}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "usage")
	body, _ := os.ReadFile(path)
	if string(body) != "1\nseq aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 2\nseq bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb 7\nuse aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 10 1 2\nuse bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb 11 3 4\n" {
		t.Fatalf("file %q", body)
	}
	before, _ := os.Stat(path)
	sample, err := commitSessionRows(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", []usageRow{{name: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", id: "10", upload: 1, download: 2}})
	if err != nil || sample.Sequence != 2 {
		t.Fatalf("unchanged %+v %v", sample, err)
	}
	if after, _ := os.Stat(path); !os.SameFile(before, after) {
		t.Fatal("unchanged usage rewritten")
	}
	sample, err = commitSessionRows(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", []usageRow{{name: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", id: "10", upload: 5, download: 6}, {name: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", id: "12", upload: 7, download: 8}})
	if err != nil || sample.Sequence != 3 || sample.UploadBytes != 12 || sample.DownloadBytes != 14 {
		t.Fatalf("two sessions %+v %v", sample, err)
	}
	body, _ = os.ReadFile(path)
	if string(body) != "1\nseq aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 3\nseq bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb 7\nuse aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 10 5 6\nuse bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb 11 3 4\nuse aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa 12 7 8\n" {
		t.Fatalf("file %q", body)
	}
	if _, err = commitSessionRows(dir, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", []usageRow{{name: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", id: "10", upload: 4, download: 6}}); err == nil {
		t.Fatal("regression accepted")
	}
}
