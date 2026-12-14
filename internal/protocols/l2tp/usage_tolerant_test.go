package l2tp

import (
	"os"
	"testing"
)

func TestUsageRowWithFieldsAddedByALaterBuildStillLoads(t *testing.T) {
	life := "1361881-c3bbc1fa-665f-4a1e-a2ab-6fec6ef51995"
	body := []byte("ada 0 5 6 2\nada 4242 1 2 3 " + life + " later-field 99\n")
	rows, err := parseUsage(body)
	if err != nil || len(rows) != 2 || rows[1].life != life || rows[1].upload != 1 || rows[1].download != 2 || rows[1].seq != 3 {
		t.Fatalf("a row with later fields was refused: %v %+v", err, rows)
	}
	dir := t.TempDir()
	if err = saveUsage(dir, rows); err != nil {
		t.Fatal(err)
	}
	if stored, _ := os.ReadFile(dir + "/usage"); string(stored) != "ada 0 5 6 2\nada 4242 1 2 3 "+life+"\n" {
		t.Fatalf("saved %q", stored)
	}
	if _, err = parseUsage([]byte("ada 4242 1 2 3 bad-life later\n")); err == nil {
		t.Fatal("a bad life was accepted because later fields followed")
	}
}
