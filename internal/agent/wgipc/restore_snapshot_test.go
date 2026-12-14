package wgipc

import (
	"os"
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/domain/command"
)

func TestRestoreSnapshotKeepsNewestAndDropsRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wireguard-restore.json")
	r := OpenRestoreSnapshot(path)
	a := "11111111-1111-1111-1111-111111111111"
	b := "22222222-2222-2222-2222-222222222222"
	psk := make([]byte, 32)
	psk[0] = 1
	r.record([]snapshotItem{{Command: command.Command{ResourceID: a, Generation: 2, Revision: 3}, PSK: psk}, {Command: command.Command{ResourceID: b, Generation: 1, Revision: 1}, PSK: psk}})
	r.record([]snapshotItem{{Command: command.Command{ResourceID: a, Generation: 1, Revision: 9}, PSK: psk}})
	got := r.load()
	if len(got) != 2 || got[a].Command.Generation != 2 {
		t.Fatalf("older command replaced newer: %+v", got[a].Command)
	}
	r.drop(a, 1)
	if _, ok := r.load()[a]; !ok {
		t.Fatal("older remove dropped a newer peer")
	}
	r.drop(a, 2)
	if _, ok := r.load()[a]; ok {
		t.Fatal("removed peer stayed in the snapshot")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode %v %v", info, err)
	}
}
