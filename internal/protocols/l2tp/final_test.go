package l2tp

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFinalAbsorbKeepsTheLargerCountAndWaitsForAPartialWrite(t *testing.T) {
	dir := t.TempDir()
	if err := saveUsage(dir, []usageRow{{name: "ctraffic", id: "700", upload: 50, download: 900, seq: 3}}); err != nil {
		t.Fatal(err)
	}
	finals := filepath.Join(dir, "final", "ctraffic")
	if err := os.MkdirAll(finals, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(finals, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("700", "700 40")
	write(".701", "701 1 1\n")
	if err := absorbL2TPFinal(dir, "ctraffic"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(finals, "700")); err != nil {
		t.Fatal("a final still being written was dropped")
	}
	if _, err := os.Stat(filepath.Join(finals, ".701")); err != nil {
		t.Fatal("a final not yet renamed was taken")
	}
	write("700", "700 60 800\n")
	if err := absorbL2TPFinal(dir, "ctraffic"); err != nil {
		t.Fatal(err)
	}
	rows, err := loadUsage(dir)
	if err != nil || len(rows) != 1 || rows[0].upload != 60 || rows[0].download != 900 {
		t.Fatalf("final lowered or lost the sampled count: %+v", rows)
	}
	write("702", "garbage")
	old := time.Now().Add(-time.Minute)
	if err = os.Chtimes(filepath.Join(finals, "702"), old, old); err != nil {
		t.Fatal(err)
	}
	if err = absorbL2TPFinal(dir, "ctraffic"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(finals, "702")); !os.IsNotExist(err) {
		t.Fatal("an old broken final stayed")
	}
}
