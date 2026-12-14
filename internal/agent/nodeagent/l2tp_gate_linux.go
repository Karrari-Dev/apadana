//go:build linux

package nodeagent

import "os"

func refreshL2TPGates() {
	raw, err := os.ReadFile(nodeChapCopy)
	if err != nil || len(raw) == 0 {
		return
	}
	counts := sessionCounts()
	next := regateChap(string(raw), snapshotHeld(), func(name string) int { return counts[name] })
	if next != string(raw) {
		_ = publishNodeChap(next)
	}
}
