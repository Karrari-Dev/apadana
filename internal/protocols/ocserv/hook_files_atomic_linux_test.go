package ocserv

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestUncappedCiscoConnectionRecordsStart(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("/bin/sh", "-c", string(connectScriptBody(dir)))
	cmd.Env = []string{"USERNAME=alice", "ID=42", "PATH=/usr/bin:/bin"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ocserv hook failed: %v: %s", err, output)
	}
	marker := filepath.Join(dir, "live", "alice", "42")
	if body, err := os.ReadFile(marker); err != nil || string(body) != "42\n" {
		t.Fatalf("uncapped connection did not record its start: %q, %v", body, err)
	}
}

func TestRetireLoginAcceptsDaemonConfirmedAbsenceAndDiscardsOldUsage(t *testing.T) {
	dir := t.TempDir()
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	tool := "#!/bin/sh\ncase \"$*\" in *' disconnect user '*) echo \"could not disconnect user '$5'\"; exit 1 ;; esac\nprintf '[]\\n'\n"
	if err := os.WriteFile(filepath.Join(bin, "occtl"), []byte(tool), 0700); err != nil {
		t.Fatal(err)
	}
	old := []usageRow{{name: "alice", id: "42", upload: 64}, {name: "other", id: "43", download: 78}}
	if err := saveUsage(dir, map[string]int64{"alice": 1, "other": 1}, old); err != nil {
		t.Fatal(err)
	}
	r := &Running{dir: dir}
	if err := r.RetireLogin("alice"); err != nil {
		t.Fatal(err)
	}
	seq, rows, err := loadUsage(dir)
	if err != nil || len(rows) != 1 || rows[0] != old[1] || seq["alice"] != 0 || seq["other"] != 1 {
		t.Fatalf("retirement did not preserve unrelated usage: %v %v %v", seq, rows, err)
	}
	if err := r.RetireLogin("alice"); err != nil {
		t.Fatalf("repeated retirement failed: %v", err)
	}
	hook := strings.ReplaceAll(string(disconnectScriptBody(dir)), "/opt/apadana/bin/apadana-panel", filepath.Join(dir, "unused-panel"))
	cmd := exec.Command("/bin/sh", "-c", hook)
	cmd.Env = []string{"USERNAME=alice", "ID=42", "STATS_BYTES_IN=64", "STATS_BYTES_OUT=12", "PATH=/usr/bin:/bin"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("late disconnect hook: %v: %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "final", "alice", "42")); !os.IsNotExist(err) {
		t.Fatalf("late disconnect recreated retired usage: %v", err)
	}
	live := filepath.Join(dir, "live", "alice")
	if err := os.MkdirAll(live, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "43"), []byte("43\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("/bin/sh", "-c", hook)
	cmd.Env = []string{"USERNAME=alice", "ID=43", "STATS_BYTES_IN=22", "STATS_BYTES_OUT=11", "PATH=/usr/bin:/bin"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("current disconnect hook: %v: %s", err, output)
	}
	if body, err := os.ReadFile(filepath.Join(dir, "final", "alice", "43")); err != nil || string(body) != "43 22 11\n" {
		t.Fatalf("current disconnect did not retain usage: %q, %v", body, err)
	}
}

func fileInode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}

func TestCapAndHeldFilesAreReplacedNotRewrittenInPlace(t *testing.T) {
	dir := t.TempDir()
	r := &Running{dir: dir}
	one, two := int64(1), int64(2)
	if err := r.writeConnectionCap("alice", &one); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "caps", "alice")
	before := fileInode(t, path)
	if err := r.writeConnectionCap("alice", &two); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(path); string(body) != "2\n" || fileInode(t, path) == before {
		t.Fatalf("the cap file was rewritten in place: %q", body)
	}
	if err := holdClient(dir, "alice"); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(dir, "held")
	before = fileInode(t, held)
	if err := holdClient(dir, "bob"); err != nil {
		t.Fatal(err)
	}
	after := fileInode(t, held)
	if after == before {
		t.Fatal("the held file the connect hook greps was appended in place")
	}
	if err := releaseClient(dir, "alice"); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(held); string(body) != "bob\n" || fileInode(t, held) == after {
		t.Fatalf("release rewrote held in place: %q", body)
	}
}
