package main

import (
	"io"
	"testing"
)

func TestBackupJobRunsOnlyAValidCommand(t *testing.T) {
	prev := runBackupJob
	defer func() { runBackupJob = prev }()
	var got string
	runBackupJob = func(journal string, uid, gid int, body string) { got = journal + " " + body }
	id := "0b2f4c1e-9a7d-4e3b-8c6a-1d2e3f4a5b6c"
	if code := run([]string{"backup-job", "--journal", "/var/lib/apadana/local-node", "--uid", "998", "--gid", "998", "--command", "create:" + id}, io.Discard, io.Discard); code != 0 || got != "/var/lib/apadana/local-node create:"+id {
		t.Fatalf("code %d got %q", code, got)
	}
	got = ""
	for _, args := range [][]string{
		{"backup-job", "--journal", "/x", "--uid", "998", "--gid", "998", "--command", "create:bad"},
		{"backup-job", "--journal", "rel", "--uid", "998", "--gid", "998", "--command", "create:" + id},
		{"backup-job", "--journal", "/x", "--uid", "0", "--gid", "998", "--command", "create:" + id},
	} {
		if code := run(args, io.Discard, io.Discard); code != 2 {
			t.Fatalf("%v code %d", args, code)
		}
	}
	if got != "" {
		t.Fatalf("invalid job ran: %q", got)
	}
}
