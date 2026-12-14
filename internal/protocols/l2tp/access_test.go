package l2tp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVolumeClosesAndHoldsTheLogin(t *testing.T) {
	volume := int64(100)
	closed, err := LimitClosed(Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10, Now: 100}, 60, 0)
	if err != nil || !closed {
		t.Fatal("shared volume stayed open")
	}
	closed, err = LimitClosed(Limit{Volume: &volume, OtherUpload: 40, OtherDownload: 10, Now: 100}, 49, 0)
	if err != nil || closed {
		t.Fatal("an open volume was closed")
	}
	closed, err = LimitClosed(Limit{Now: 100, Deadline: 100}, 0, 0)
	if err != nil || !closed {
		t.Fatal("the reached date stayed open")
	}
	if _, err = LimitClosed(Limit{Volume: &volume, OtherUpload: -1, Now: 100}, 0, 0); err == nil {
		t.Fatal("a negative total was accepted")
	}
	secret := []byte("ABCDEFGHJKLMNPQRST23")
	kept := omitHeld([]Login{{Name: "keptuser", Password: secret}, {Name: "olduser", Password: secret}}, []string{"olduser"})
	if len(kept) != 1 || kept[0].Name != "keptuser" {
		t.Fatal("the closed login was still admitted")
	}
	up, down, rows, err := projectRows(nil, "l2tpuser", "4034719", 20, 5, true)
	if err != nil || up != 20 || down != 5 || len(rows) != 1 {
		t.Fatal("the call sample was not kept")
	}
	up, down, rows, err = projectRows(rows, "l2tpuser", "4034719", 25, 5, true)
	if err != nil || up != 25 || down != 5 {
		t.Fatal("the call sample decreased or was doubled")
	}
	if up, _, _, err = projectRows(rows, "l2tpuser", "4034719", 24, 5, true); err != nil || up != 25 {
		t.Fatal("a smaller counter replaced the sample")
	}
	cap := int64(1)
	if !overConnectionCap(append(rows, usageRow{name: "l2tpuser", id: "2"}), "l2tpuser", &cap) {
		t.Fatal("the extra call was allowed")
	}
	if overConnectionCap(rows, "l2tpuser", &cap) {
		t.Fatal("the first call was refused")
	}
	if !admissionFull(1, &cap) || admissionFull(0, &cap) {
		t.Fatal("a full live cap still admitted the next login")
	}
	if admissionFull(3, nil) {
		t.Fatal("an empty cap refused a login")
	}
	nine := int64(9)
	if !admissionFull(9, &nine) || admissionFull(8, &nine) {
		t.Fatal("a cap above 8 was treated as unlimited")
	}
	if !overConnectionCap(append(rows, usageRow{name: "l2tpuser", id: "2"}, usageRow{name: "l2tpuser", id: "3"}, usageRow{name: "l2tpuser", id: "4"}, usageRow{name: "l2tpuser", id: "5"}, usageRow{name: "l2tpuser", id: "6"}, usageRow{name: "l2tpuser", id: "7"}, usageRow{name: "l2tpuser", id: "8"}, usageRow{name: "l2tpuser", id: "9"}, usageRow{name: "l2tpuser", id: "10"}), "l2tpuser", &nine) {
		t.Fatal("the tenth call was allowed")
	}
	usageDir := t.TempDir()
	rows[0].seq = 1
	if err = saveUsage(usageDir, rows); err != nil {
		t.Fatal("fixture")
	}
	final := filepath.Join(usageDir, "final")
	if err = os.Mkdir(final, 0700); err != nil || os.WriteFile(filepath.Join(final, "l2tpuser"), []byte("4034719 25 9\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	if err = absorbL2TPFinal(usageDir, "l2tpuser"); err != nil {
		t.Fatal("final counters were rejected")
	}
	stored, loadErr := loadUsage(usageDir)
	if loadErr != nil || len(stored) != 1 || stored[0].upload != 25 || stored[0].download != 9 {
		t.Fatal("final counters were not kept")
	}
	if _, statErr := os.Lstat(filepath.Join(final, "l2tpuser")); !os.IsNotExist(statErr) {
		t.Fatal("final counters stayed after they were stored")
	}
	dir := t.TempDir()
	if err = holdName(dir, "olduser"); err != nil {
		t.Fatal(err)
	}
	names, err := readHeld(dir)
	if err != nil || len(names) != 1 || names[0] != "olduser" {
		t.Fatal("the closed login was not held")
	}
	if err = releaseName(dir, "olduser"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(filepath.Join(dir, "held")); !os.IsNotExist(err) {
		t.Fatal("an open login stayed held")
	}
}

func TestEndedCallIsRecordedWhileAnotherCallRemains(t *testing.T) {
	dir := t.TempDir()
	name := "paneluser"
	final := filepath.Join(dir, "final", name)
	if err := os.MkdirAll(final, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(final, "11"), []byte("11 40 15\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(final, "12"), []byte("12 7 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := absorbL2TPFinal(dir, name); err != nil {
		t.Fatal(err)
	}
	if err := absorbL2TPFinal(dir, name); err != nil {
		t.Fatal(err)
	}
	rows, err := loadUsage(dir)
	if err != nil || len(rows) != 2 {
		t.Fatal("each ended call was not stored once")
	}
	got := map[string][2]int64{}
	for _, row := range rows {
		got[row.id] = [2]int64{row.upload, row.download}
	}
	if got["11"] != [2]int64{40, 15} || got["12"] != [2]int64{7, 9} {
		t.Fatal("a call total was recorded twice or lost")
	}
}
