//go:build linux

package backup

import (
	"reflect"
	"testing"
)

func TestRestartRestoredServicesOrder(t *testing.T) {
	prevUnit := restartServiceUnit
	prevStop := stopServiceUnit
	prevReset := resetLocalNodeState
	prevDelay := restartDelay
	defer func() {
		restartServiceUnit = prevUnit
		stopServiceUnit = prevStop
		resetLocalNodeState = prevReset
		restartDelay = prevDelay
	}()
	restartDelay = 0
	var got []string
	stopServiceUnit = func(unit string) error {
		got = append(got, "stop:"+unit)
		return nil
	}
	resetLocalNodeState = func() {
		got = append(got, "reset-local-node")
	}
	restartServiceUnit = func(unit string) error {
		got = append(got, "restart:"+unit)
		return nil
	}
	if status := restartRestoredServices("test-job"); status != "ok" {
		t.Fatalf("status = %q, want ok", status)
	}
	want := []string{
		"stop:apadana-local-node.socket",
		"stop:apadana-local-node.service",
		"stop:apadana-network.service",
		"reset-local-node",
		"restart:apadana-network.service",
		"restart:apadana-local-node.socket",
		"restart:apadana-local-node.service",
		"restart:apadana-charon.service",
		"restart:apadana-panel.service",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restarted = %v, want %v", got, want)
	}
}
