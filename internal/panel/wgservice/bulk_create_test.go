package wgservice

import (
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
)

func TestBulkNamesPadLikeTheDialog(t *testing.T) {
	names, err := BulkNames("user", 1, 10)
	if err != nil || len(names) != 10 || names[0] != "user01" || names[1] != "user02" || names[9] != "user10" {
		t.Fatal("range names", names, err)
	}
	wide, err := BulkNames("n", 8, 3)
	if err != nil || len(wide) != 3 || wide[0] != "n08" || wide[1] != "n09" || wide[2] != "n10" {
		t.Fatal("wide range", wide, err)
	}
	if _, err = BulkNames("user", 1, 501); err == nil {
		t.Fatal("oversized batch accepted")
	}
}

func TestOneUnacknowledgedUserStaysUnready(t *testing.T) {
	policy := users.Policy{WireGuardEnabled: true, OpenVPNEnabled: true, AnyConnectEnabled: true, L2TPEnabled: true}
	since := time.Now().Add(-time.Second)
	reloaded := map[string]time.Time{"openvpn": time.Now(), "anyconnect": time.Now(), "l2tp": time.Now()}
	if !userBatchReady(true, policy, reloaded, since) {
		t.Fatal("acknowledged user was not ready")
	}
	if userBatchReady(false, policy, reloaded, since) {
		t.Fatal("unacknowledged user became ready")
	}
	if userBatchReady(true, policy, map[string]time.Time{"openvpn": time.Now()}, since) {
		t.Fatal("a missing protocol reload readied the user")
	}
}

func TestBatchPlansOneReloadPerProtocol(t *testing.T) {
	service := &Service{}
	policy := users.Policy{WireGuardEnabled: true, OpenVPNEnabled: true, AnyConnectEnabled: true, L2TPEnabled: true}
	service.notePlanned(policy)
	for _, name := range []string{"wireguard", "openvpn", "anyconnect", "l2tp"} {
		if service.PlannedReloads(name) != 1 {
			t.Fatal("reload was not once", name, service.PlannedReloads(name))
		}
	}
}
