package nodeagent

import (
	"errors"
	"testing"
)

func TestPSKFailureIsReportedWithTheRotation(t *testing.T) {
	ack, fail, note := commandOutcome(agentCommand{ID: 7, Kind: "psk", Payload: []byte(`{"psk":"secret","rotation_id":"rot-9"}`)}, errors.New("ipsec did not restart"))
	if ack || fail == nil || note != "" || fail.ID != 7 || fail.Rotation != "rot-9" || fail.Error != "ipsec did not restart" {
		t.Fatal(ack, fail, note)
	}
	ack, fail, note = commandOutcome(agentCommand{ID: 8, Kind: "restart"}, errors.New("no"))
	if ack || fail != nil || note != "" {
		t.Fatal(ack, fail, note)
	}
	ack, fail, note = commandOutcome(agentCommand{ID: 9, Kind: "psk", Payload: []byte(`{"rotation_id":"rot-1"}`)}, nil)
	if !ack || fail != nil || note != "" {
		t.Fatal(ack, fail, note)
	}
}

func TestPSKWritesReloadsAndPublishesBeforeAck(t *testing.T) {
	var steps []string
	err := applyPSK(func() error { steps = append(steps, "write"); return nil }, func() error { steps = append(steps, "reload"); return nil }, func() error { steps = append(steps, "publish"); return nil })
	if err != nil || len(steps) != 3 || steps[0] != "write" || steps[1] != "reload" || steps[2] != "publish" {
		t.Fatalf("a PSK change ran %v (%v), want write then reload then publish", steps, err)
	}
}

func TestPSKWriteFailureSkipsTheReloadControl(t *testing.T) {
	reloaded := false
	err := applyPSK(func() error { return errors.New("key was not written") }, func() error { reloaded = true; return nil }, func() error { t.Fatal("unexpected publish"); return nil })
	ack, fail, _ := commandOutcome(agentCommand{ID: 5, Kind: "psk", Payload: []byte(`{"rotation_id":"rot-5"}`)}, err)
	if reloaded || ack || fail == nil || fail.Error != "key was not written" || fail.Rotation != "rot-5" {
		t.Fatal("a failed PSK write was not reported as a failed rotation", reloaded, ack, fail)
	}
}

func TestPSKCannotAckWhenPublishingAfterReloadFails(t *testing.T) {
	err := applyPSK(func() error { return nil }, func() error { return nil }, func() error { return errors.New("profile upload failed") })
	ack, fail, _ := commandOutcome(agentCommand{ID: 15, Kind: "psk", Payload: []byte(`{"rotation_id":"rot-15"}`)}, err)
	if ack || fail == nil || fail.Rotation != "rot-15" || fail.Error != "profile upload failed" {
		t.Fatal("profile upload failure acknowledged")
	}
}
