//go:build linux

package nodeagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEndL2TPCallTerminatesOnlyPPPD(t *testing.T) {
	dir := t.TempDir()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	body, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	pppd := filepath.Join(dir, "pppd")
	if err = os.WriteFile(pppd, body, 0755); err != nil {
		t.Fatal(err)
	}
	other := exec.Command(sleep, "30")
	if err = other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Process.Kill()
	slot := filepath.Join(dir, "slot")
	if err = os.WriteFile(slot, []byte("ppp0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if endL2TPCall(slot, other.Process.Pid) == nil {
		t.Fatal("a process that is not pppd was accepted")
	}
	if !processRunning(other.Process.Pid) {
		t.Fatal("a process that is not pppd was signalled")
	}
	call := exec.Command(pppd, "30")
	if err = call.Start(); err != nil {
		t.Fatal(err)
	}
	defer call.Process.Kill()
	commPath := filepath.Join("/proc", strconv.Itoa(call.Process.Pid), "comm")
	deadline := time.Now().Add(time.Second)
	for {
		comm, err := os.ReadFile(commPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(comm)) == "pppd" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pppd fixture did not finish starting")
		}
		time.Sleep(time.Millisecond)
	}
	done := make(chan struct{})
	go func() { _ = call.Wait(); close(done) }()
	if err = endL2TPCall(slot, call.Process.Pid); err != nil {
		t.Fatal(err)
	}
	<-done
	if _, err = os.Stat(slot); err != nil {
		t.Fatal("the slot belongs to the disconnect script while pppd ends cleanly")
	}
	if err = endL2TPCall(slot, call.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(slot); !os.IsNotExist(err) {
		t.Fatal("the slot of an ended call was kept")
	}
}
