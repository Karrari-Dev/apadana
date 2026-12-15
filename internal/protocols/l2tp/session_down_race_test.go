package l2tp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runSessionDown(t *testing.T, failingRead bool) (string, bool) {
	t.Helper()
	return runSessionDownWithFinalBlock(t, failingRead, false)
}

func runSessionDownWithFinalBlock(t *testing.T, failingRead, blockedFinal bool) (string, bool) {
	t.Helper()
	root := t.TempDir()
	script := strings.ReplaceAll(string(sessionDownScript()), "/var/lib/apadana/", root+"/")
	script = strings.ReplaceAll(script, "/sys/class/net/", root+"/net/")
	path := filepath.Join(root, "session-down")
	pid := fmt.Sprint(os.Getpid())
	files := map[string]string{
		path: script,
		filepath.Join(root, "l2tp", "calls", "alice", pid):           pid + "\nppp7\n",
		filepath.Join(root, "l2tp", "live", "alice", pid):            pid + "\n",
		filepath.Join(root, "net", "ppp7", "statistics", "rx_bytes"): "500\n",
		filepath.Join(root, "net", "ppp7", "statistics", "tx_bytes"): "900\n",
	}
	if blockedFinal {
		files[filepath.Join(root, "l2tp", "final")] = "not a directory"
	}
	if failingRead {
		files[filepath.Join(root, "bin", "tr")] = "#!/bin/sh\nexit 1\n"
	}
	for p, body := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(path)
	cmd.Env = []string{"PATH=" + root + "/bin:/usr/bin:/bin", "PEERNAME=alice", "IFNAME=ppp7", "BYTES_SENT=18673208", "BYTES_RCVD=33157"}
	_, _ = cmd.CombinedOutput()
	body, _ := os.ReadFile(filepath.Join(root, "l2tp", "final", "alice", pid))
	_, err := os.Stat(filepath.Join(root, "l2tp", "live", "alice", pid))
	return strings.TrimSpace(string(body)), os.IsNotExist(err)
}

func TestSessionDownWhenTheInterfaceVanishesMidReadKeepsTheFinal(t *testing.T) {
	final, liveGone := runSessionDown(t, true)
	if f := strings.Fields(final); len(f) != 3 || f[1] != "33157" || f[2] != "18673208" || !liveGone {
		t.Fatalf("a failed sysfs read lost the final (%q) or left the live slot (gone=%t)", final, liveGone)
	}
}

func TestSessionDownReadsTheInterfaceControl(t *testing.T) {
	final, liveGone := runSessionDown(t, false)
	if f := strings.Fields(final); len(f) != 3 || f[1] != "500" || f[2] != "900" || !liveGone {
		t.Fatalf("control: interface counters not used (%q, gone=%t)", final, liveGone)
	}
}

func TestSessionDownDropsLiveSeatEvenWhenFinalWriteIsBlocked(t *testing.T) {
	_, liveGone := runSessionDownWithFinalBlock(t, false, true)
	if !liveGone {
		t.Fatal("accounting storage failure stranded an exclusive L2TP seat")
	}
}
