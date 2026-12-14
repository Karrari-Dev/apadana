package nodesvc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func runUploadRig(t *testing.T, command string, stdin []byte, path string) error {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Env = append(os.Environ(), "PATH="+path)
	return cmd.Run()
}

func TestAgentUploadKeepsTheOldFileWhenTheCopyIsCutAndCanPutItBack(t *testing.T) {
	dir := t.TempDir()
	remote := filepath.Join(dir, "apadana agent")
	old := []byte("old agent\n")
	if err := os.WriteFile(remote, old, 0o700); err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("new agent body "), 4096)
	sum := sha256.Sum256(body)
	command := uploadCommand(remote, hex.EncodeToString(sum[:]))
	if err := runUploadRig(t, command, body[:len(body)/2], os.Getenv("PATH")); err == nil {
		t.Fatal("a cut copy was accepted")
	}
	if got, _ := os.ReadFile(remote); !bytes.Equal(got, old) {
		t.Fatalf("a cut copy replaced the agent (%d bytes)", len(got))
	}
	if _, err := os.Stat(remote + ".new"); !os.IsNotExist(err) {
		t.Fatal("a cut copy left its .new file")
	}
	if err := runUploadRig(t, command, body, os.Getenv("PATH")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(remote); !bytes.Equal(got, body) {
		t.Fatal("the full copy was not placed")
	}
	if got, _ := os.ReadFile(remote + ".prev"); !bytes.Equal(got, old) {
		t.Fatal("the previous agent was not kept")
	}
	stub := t.TempDir()
	if err := os.WriteFile(filepath.Join(stub, "systemctl"), []byte("#!/bin/sh\necho \"$@\" > \""+filepath.Join(dir, "restarted")+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runUploadRig(t, restoreCommand(remote), nil, stub+":"+os.Getenv("PATH")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(remote); !bytes.Equal(got, old) {
		t.Fatal("restore did not put the previous agent back")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "restarted")); string(got) != "restart apadana-agent\n" {
		t.Fatalf("restore restart call %q", got)
	}
}
