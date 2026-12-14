//go:build linux

package nodeagent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

var slotPrune struct {
	sync.Mutex
	at time.Time
}

func pruneLiveSlotsWith(reads *toolReads) {
	slotPrune.Lock()
	if !slotPrune.at.IsZero() && time.Since(slotPrune.at) < 10*time.Second {
		slotPrune.Unlock()
		return
	}
	slotPrune.at = time.Now()
	slotPrune.Unlock()
	pruneSlots(filepath.Join(stateDir, "l2tp", "live"), func(_, id string) bool { return pppdAlive(id) })
	out, err := reads.output(context.Background(), "occtl", "-n", "-s", ciscoControlSocket(), "--json", "show", "users")
	if err != nil {
		return
	}
	rows, _, ok := ciscoLive(string(out))
	if !ok {
		return
	}
	listed := make(map[string]bool, len(rows))
	for _, row := range rows {
		listed[row.Username+"/"+row.SessionID] = true
	}
	pruneSlots(filepath.Join(stateDir, "ocserv", "live"), func(user, id string) bool { return listed[user+"/"+id] })
}

func pppdAlive(id string) bool {
	pid, err := strconv.Atoi(id)
	if err != nil || pid <= 1 {
		return false
	}
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	return err == nil && string(bytes.TrimSpace(comm)) == "pppd"
}

func pruneSlots(root string, alive func(user, id string) bool) {
	users, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, user := range users {
		if !user.IsDir() {
			continue
		}
		dir := filepath.Join(root, user.Name())
		slots, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, slot := range slots {
			if slot.IsDir() || alive(user.Name(), slot.Name()) {
				continue
			}
			info, err := slot.Info()
			if err != nil || time.Since(info.ModTime()) < 15*time.Second {
				continue
			}
			_ = os.Remove(filepath.Join(dir, slot.Name()))
		}
	}
}
