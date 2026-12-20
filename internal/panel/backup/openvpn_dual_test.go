package backup

import (
	"strings"
	"testing"
)

func TestOpenVPNDualBackupKeepsBothServerConfigs(t *testing.T) {
	for _, rel := range []string{
		"var/lib/apadana/openvpn/server.conf",
		"var/lib/apadana/openvpn/server-tcp.conf",
	} {
		if isTransientIdentity(rel) {
			t.Fatalf("%s must be archived", rel)
		}
		covered := false
		for _, root := range identityRoots {
			if rel == root || strings.HasPrefix(rel, root+"/") {
				covered = true
			}
		}
		if !covered {
			t.Fatalf("%s outside identity roots", rel)
		}
	}
}

func TestOpenVPNDualRestoreTransportTransitions(t *testing.T) {
	if got := staleOpenVPNTCPFiles(true, true); len(got) != 0 {
		t.Fatalf("both-mode archive must keep TCP files, removed %v", got)
	}
	got := staleOpenVPNTCPFiles(true, false)
	if len(got) != 2 || got[0] != "/var/lib/apadana/openvpn/server-tcp.conf" || got[1] != "/var/lib/apadana/openvpn/mgmt-tcp.sock" {
		t.Fatalf("single-transport archive must drop TCP instance, got %v", got)
	}
	if got := staleOpenVPNTCPFiles(false, false); len(got) != 0 {
		t.Fatalf("archive without OpenVPN must not touch live files, got %v", got)
	}
}
