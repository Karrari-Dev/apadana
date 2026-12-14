//go:build linux

package nodeagent

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestProcessLifeTellsProcessesApart(t *testing.T) {
	own := processLife(os.Getpid())
	if own == "" || processLife(os.Getpid()) != own || !strings.HasSuffix(own, "-"+bootID()) {
		t.Fatalf("own life %q is not stable", own)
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

func TestCiscoSessionLifeIsItsConnectTime(t *testing.T) {
	_, samples, ok := ciscoLive(`[{"ID":5,"Username":"ada","RX":"10","TX":"20","raw_connected_at":1800000004,"Connected at":"2027-01-15 08:00"},{"ID":6,"Username":"ada","RX":"1","TX":"2","Connected at":"2027-01-15 08:00"},{"ID":7,"Username":"ada","RX":"1","TX":"2"}]`)
	if !ok || len(samples) != 3 {
		t.Fatalf("samples %v %v", samples, ok)
	}
	if samples[0].Life != "1800000004" || samples[1].Life == "" || samples[1].Life == samples[0].Life || samples[2].Life != "" {
		t.Fatalf("lives %q %q %q", samples[0].Life, samples[1].Life, samples[2].Life)
	}
}
