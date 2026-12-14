//go:build linux

package l2tp

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestProcessLifeTellsProcessesApart(t *testing.T) {
	own := processLife(os.Getpid())
	if own == "" || processLife(os.Getpid()) != own || !strings.HasSuffix(own, "-"+bootID()) || !validLife(own) {
		t.Fatalf("own life %q is not stable or not storable", own)
	}
	time.Sleep(50 * time.Millisecond)
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if child := processLife(cmd.Process.Pid); child == "" || child == own {
		t.Fatalf("child life %q, parent %q", child, own)
	}
	if processLife(1<<30) != "" {
		t.Fatal("a missing process has a life")
	}
}
