package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func cancelUnitInput() wgCancelInput {
	return wgCancelInput{OperationID: "77777777-7777-4777-8777-777777777777", NodeID: testNode, ResourceID: "88888888-8888-4888-8888-888888888888", ExpectedGeneration: 1, ExpectedRevision: 1}
}

func TestWGNeverDispatchedUnitControl(t *testing.T) {
	for name, edit := range map[string]func(*wgCancelInput){
		"operation":  func(v *wgCancelInput) { v.OperationID = "bad" },
		"node":       func(v *wgCancelInput) { v.NodeID = "bad" },
		"resource":   func(v *wgCancelInput) { v.ResourceID = "bad" },
		"generation": func(v *wgCancelInput) { v.ExpectedGeneration = 0 },
		"revision":   func(v *wgCancelInput) { v.ExpectedRevision = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			v := cancelUnitInput()
			edit(&v)
			if _, _, err := encodeWGCancel(v); !errors.Is(err, ErrWGInvalid) {
				t.Fatal("invalid cancellation control accepted")
			}
		})
	}
	a := cancelUnitInput()
	raw, digest, err := encodeWGCancel(a)
	if err != nil || len(raw) == 0 || digest == ([32]byte{}) {
		t.Fatal("valid canonical cancellation control rejected")
	}
	a.Retire = true
	other, sum, err := encodeWGCancel(a)
	if err != nil || string(raw) == string(other) || digest == sum {
		t.Fatal("retire selector is not part of immutable request identity")
	}
}

func TestWGNeverDispatchedUnitCommandMarkers(t *testing.T) {
	marker, until := "11111111-3333-4333-8333-111111111111", time.Now()
	for _, tc := range []struct {
		name string
		edit func(*wgCancelCommandState)
	}{
		{"leased", func(v *wgCancelCommandState) { v.state = "leased" }},
		{"applied", func(v *wgCancelCommandState) { v.state = "applied" }},
		{"superseded", func(v *wgCancelCommandState) { v.state = "superseded" }},
		{"attempted", func(v *wgCancelCommandState) { v.attempts = 1 }},
		{"lease-token", func(v *wgCancelCommandState) { v.lease = &marker }},
		{"lease-expiry", func(v *wgCancelCommandState) { v.until = &until }},
		{"completed-token", func(v *wgCancelCommandState) { v.completed = &marker }},
		{"finished", func(v *wgCancelCommandState) { v.finished = &until }},
		{"error", func(v *wgCancelCommandState) { v.code = &marker }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := wgCancelCommandState{state: "queued"}
			tc.edit(&v)
			if v.neverDispatched() {
				t.Fatal("attempt/lease/completion/error marker accepted as no delivery")
			}
		})
	}
	if !(wgCancelCommandState{state: "queued"}).neverDispatched() {
		t.Fatal("untouched queued command rejected")
	}
}

func TestWGNeverDispatchedUnitCounterProof(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*wgCancelCounter)
	}{
		{"node", func(v *wgCancelCounter) { v.node = otherNode }},
		{"user", func(v *wgCancelCounter) { v.user = otherNode }},
		{"protocol", func(v *wgCancelCounter) { v.protocol = "openvpn" }},
		{"baseline-sequence", func(v *wgCancelCounter) { v.baseSequence = 2 }},
		{"baseline-up", func(v *wgCancelCounter) { v.baseUp = 1 }},
		{"baseline-down", func(v *wgCancelCounter) { v.baseDown = 1 }},
		{"baseline-terminal", func(v *wgCancelCounter) { v.baseTerminal = true }},
		{"sequence", func(v *wgCancelCounter) { v.sequence = 2 }},
		{"upload", func(v *wgCancelCounter) { v.up = 1 }},
		{"download", func(v *wgCancelCounter) { v.down = 1 }},
		{"terminal", func(v *wgCancelCounter) { v.terminal = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := wgCancelCounter{node: testNode, user: testNode, protocol: "wireguard", baseSequence: 1, sequence: 1}
			tc.edit(&v)
			if v.untouched(testNode, testNode) {
				t.Fatal("changed or mismatched counter accepted as untouched zero")
			}
		})
	}
	v := wgCancelCounter{node: testNode, user: testNode, protocol: "wireguard", baseSequence: 1, sequence: 1}
	if !v.untouched(testNode, testNode) || v.closedZero(testNode, testNode) {
		t.Fatal("untouched and cancelled terminal proofs are not distinct")
	}
	v.sequence, v.terminal = 2, true
	if !v.closedZero(testNode, testNode) || v.untouched(testNode, testNode) {
		t.Fatal("exact central cancellation terminal proof rejected")
	}
}

func TestWGNeverDispatchedUnitInvalidBeforeStorage(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	if _, err := s.CancelNeverDispatchedTx(nil, nil, testNode, testNode, testNode, 1, 1, false); !errors.Is(err, ErrWGInvalid) {
		t.Fatal("nil context/transaction accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.CancelNeverDispatchedTx(ctx, forbiddenSecretTx{}, testNode, testNode, testNode, 1, 1, false); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context reached storage")
	}
	if err := s.VerifyNeverDispatchedTx(context.Background(), nil, testNode, testNode, testNode); !errors.Is(err, ErrWGInvalid) {
		t.Fatal("nil verification transaction accepted")
	}
}
