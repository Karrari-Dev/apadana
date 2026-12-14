package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/backup"
)

func TestRestoreAppliesSSLBeforeCommit(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "api", "state")
	out := backup.OutputDir(runtime)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(out, "job.status")
	prevRun, prevApply := runHostCommand, applyRestoreSSL
	t.Cleanup(func() {
		runHostCommand = prevRun
		applyRestoreSSL = prevApply
	})
	var commands []string
	write := func(token string) {
		t.Helper()
		if err := os.WriteFile(status, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ssl")
	applyRestoreSSL = func(path string) error {
		if !strings.HasSuffix(path, filepath.Join("backup-out", "job.ssl")) {
			t.Fatalf("ssl path %s", path)
		}
		return errors.New("ssl")
	}
	runHostCommand = func(journal string, uid, gid int, command string) {
		commands = append(commands, command)
		write("failed")
	}
	if token := concludeRestore(runtime, "job", "journal", 1, 1); token != "failed" || len(commands) != 1 || commands[0] != "rollback:job" {
		t.Fatal(token, commands)
	}
	write("ssl")
	commands = nil
	applyRestoreSSL = func(string) error { return nil }
	runHostCommand = func(journal string, uid, gid int, command string) {
		commands = append(commands, command)
		write("ok")
	}
	if token := concludeRestore(runtime, "job", "journal", 1, 1); token != "ok" || len(commands) != 1 || commands[0] != "commit:job" {
		t.Fatal(token, commands)
	}
	write("ok")
	commands = nil
	if token := concludeRestore(runtime, "job", "journal", 1, 1); token != "ok" || len(commands) != 0 {
		t.Fatal(token, commands)
	}
}

func TestRestoreStartsThePanelOnlyWhenItWasRunning(t *testing.T) {
	prev := panelService
	t.Cleanup(func() { panelService = prev })
	var calls []string
	panelService = func(action string) error {
		calls = append(calls, action)
		if action == "is-active" {
			return errors.New("inactive")
		}
		return nil
	}
	var errOut bytes.Buffer
	start, code := stopPanelForRestore(&errOut)
	start()
	if code != 0 || len(calls) != 1 || calls[0] != "is-active" || errOut.Len() != 0 {
		t.Fatal(code, calls, errOut.String())
	}
	calls = nil
	active := true
	panelService = func(action string) error {
		calls = append(calls, action)
		if action == "is-active" && !active {
			return errors.New("inactive")
		}
		if action == "stop" {
			active = false
		}
		return nil
	}
	start, code = stopPanelForRestore(&errOut)
	start()
	if code != 0 || strings.Join(calls, ",") != "is-active,stop,start" {
		t.Fatal(code, calls)
	}
	calls = nil
	errOut.Reset()
	panelService = func(action string) error {
		calls = append(calls, action)
		if action == "stop" {
			return errors.New("stop")
		}
		return nil
	}
	start, code = stopPanelForRestore(&errOut)
	start()
	if code != 1 || !strings.Contains(errOut.String(), "restore failed") || strings.Join(calls, ",") != "is-active,stop,is-active" {
		t.Fatal(code, calls, errOut.String())
	}
}

func TestResetAdminRejectsTwoPasswordSources(t *testing.T) {
	var errOut bytes.Buffer
	if code := hostUser("reset-admin", []string{"--password", "NewPassword99", "--password-file", "/tmp/secret"}, io.Discard, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage:") {
		t.Fatal(code, errOut.String())
	}
	errOut.Reset()
	if code := hostUser("reset-admin", nil, io.Discard, &errOut); code != 2 {
		t.Fatal(code, errOut.String())
	}
}

func TestPasswordFileRequiresMode0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("NewPassword99\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(path); err == nil {
		t.Fatal("wide file accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSecretFile(path)
	if err != nil || got != "NewPassword99" {
		t.Fatal(err, got)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(link); err == nil {
		t.Fatal("symlink accepted")
	}
	wide := filepath.Join(dir, "wide")
	if err := os.WriteFile(wide, []byte(strings.Repeat("a", 1024)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = readSecretFile(wide)
	if err != nil || len(got) != 1024 {
		t.Fatal(err, len(got))
	}
	tooWide := filepath.Join(dir, "too-wide")
	if err := os.WriteFile(tooWide, []byte(strings.Repeat("b", 1025)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(tooWide); err == nil {
		t.Fatal("password longer than 1024 accepted")
	}
}
