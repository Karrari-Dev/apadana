package openvpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEndedSessionsFoldIntoOneRowWithoutLosingOrRepeatingBytes(t *testing.T) {
	dir := t.TempDir()
	alice, bob := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	live, ended, pending := "170000000100000001", "170000000200000002", "170000000300000003"
	for _, r := range []usageRow{{name: alice, id: live, upload: 10, download: 20}, {name: alice, id: ended, upload: 100, download: 200}, {name: alice, id: pending, upload: 1000, download: 2000}, {name: bob, id: ended, upload: 7, download: 8}} {
		if _, err := commitSessionUsage(dir, r.name, r.id, r.upload, r.download); err != nil {
			t.Fatal(err)
		}
	}
	total := func(name string) (int64, int64) {
		s, ok, err := recordedSample(dir, name)
		if err != nil || !ok {
			t.Fatal(err)
		}
		return s.UploadBytes, s.DownloadBytes
	}
	final := filepath.Join(dir, "final", alice)
	if err := os.MkdirAll(final, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(final, "1700000003-10x0x0x3"), []byte("1500 2500\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alive := []usageRow{{name: alice, id: live, upload: 10, download: 20}}
	t0 := time.Unix(1800000000, 0)
	if err := foldEndedSessions(dir, alice, alive, t0); err != nil {
		t.Fatal(err)
	}
	if _, rows, _ := loadUsage(dir); len(rows) != 4 {
		t.Fatal("folded before the grace period", rows)
	}
	reconnect := "170000000400000004"
	alive = append(alive, usageRow{name: alice, id: reconnect, upload: 5, download: 6})
	if _, err := commitSessionRows(dir, alice, alive); err != nil {
		t.Fatal(err)
	}
	if err := foldEndedSessions(dir, alice, alive, t0.Add(foldGrace)); err != nil {
		t.Fatal(err)
	}
	seq, rows, _ := loadUsage(dir)
	ids := map[string]usageRow{}
	for _, r := range rows {
		if r.name == alice {
			ids[r.id] = r
		}
	}
	if len(ids) != 4 || ids[foldID].upload != 100 || ids[foldID].download != 200 || ids[pending].upload != 1000 || ids[reconnect].upload != 5 || seq[foldKey(alice)] != 1700000002 {
		t.Fatal("fold", ids, seq)
	}
	if up, down := total(alice); up != 1115 || down != 2226 {
		t.Fatal("total changed by the fold", up, down)
	}
	if up, down := total(bob); up != 7 || down != 8 {
		t.Fatal("other user touched", up, down)
	}
	if err := absorbOpenVPNFinal(dir, alice, alive); err != nil {
		t.Fatal(err)
	}
	if up, down := total(alice); up != 1615 || down != 2726 {
		t.Fatal("final after the fold window", up, down)
	}
	if err := os.WriteFile(filepath.Join(final, "1700000002-10x0x0x2"), []byte("150 250\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := absorbOpenVPNFinal(dir, alice, alive); err != nil {
		t.Fatal(err)
	}
	if up, down := total(alice); up != 1615 || down != 2726 {
		t.Fatal("final of a folded session counted again", up, down)
	}
	if err := foldEndedSessions(dir, alice, alive, t0.Add(2*foldGrace)); err != nil {
		t.Fatal(err)
	}
	_, rows, _ = loadUsage(dir)
	for _, r := range rows {
		if r.id == pending {
			t.Fatal("session not folded after its final", rows)
		}
	}
	if up, down := total(alice); up != 1615 || down != 2726 {
		t.Fatal("total changed by folding the finished session", up, down)
	}
	if err := foldEndedSessions(dir, alice, nil, t0.Add(3*foldGrace)); err != nil {
		t.Fatal(err)
	}
	if err := foldEndedSessions(dir, alice, nil, t0.Add(4*foldGrace)); err != nil {
		t.Fatal(err)
	}
	_, rows, _ = loadUsage(dir)
	count := 0
	for _, r := range rows {
		if r.name == alice {
			count++
		}
	}
	if count != 1 {
		t.Fatal("ended sessions left", rows)
	}
	if up, down := total(alice); up != 1615 || down != 2726 {
		t.Fatal("total changed by the last fold", up, down)
	}
	body, _ := os.ReadFile(filepath.Join(dir, "usage"))
	if !strings.Contains(string(body), "fold "+alice+" 1700000004 1615 2726\n") {
		t.Fatalf("fold mark not stored %q", body)
	}
	parsedUsage.mu.Lock()
	parsedUsage.seq = nil
	parsedUsage.mu.Unlock()
	if up, _ := total(alice); up != 1615 {
		t.Fatal("reparsed total", up)
	}
}
