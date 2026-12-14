package wgipc

import (
	"context"
	"errors"
	"testing"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/platform/journal"
)

func TestRecoveryRPCRejectsNoninitialCommandBeforeMaterial(t *testing.T) {
	for _, mode := range []string{"remove", "generation", "revision"} {
		t.Run(mode, func(t *testing.T) {
			cmd, _, psk := materialFixture(t, 1)
			switch mode {
			case "remove":
				cmd.Operation = "remove"
			case "generation":
				cmd.Generation++
			case "revision":
				cmd.Revision++
			}

			var client Client
			if _, err := client.ApplyAccountedRecovery(context.Background(), cmd, journal.CounterBinding{}, psk); !errors.Is(err, wireguardexec.ErrInvalid) {
				t.Fatal("client accepted noninitial recovery")
			}
			s := &Server{node: cmd.NodeID}
			if err := s.execute(context.Background(), wireguardexec.VerifiedCaller{}, &frame{Kind: "apply_recovery", Command: &cmd, Binding: &journal.CounterBinding{}}, &frame{}); !errors.Is(err, wireguardexec.ErrInvalid) {
				t.Fatal("ROOT accepted noninitial recovery")
			}
		})
	}
}

func TestRecoveryRPCIsDistinctCanonicalRequest(t *testing.T) {
	cmd, _, psk := materialFixture(t, 1)
	b := journal.CounterBinding{Lifetime: cmd.ID, NodeID: cmd.NodeID, ResourceID: cmd.ResourceID, UserID: materialOther, Generation: 1, Protocol: "wireguard"}
	f := frame{Version: 2, Kind: "apply_recovery", ID: fixtureID, Nonce: fixtureID, Command: &cmd, Binding: &b, PSK: append([]byte(nil), psk[:]...)}
	defer f.clear()
	raw, err := encode(f)
	defer clear(raw)
	if err != nil {
		t.Fatal("encode explicit recovery")
	}
	again, err := decode(raw)
	defer again.clear()
	if err != nil || !equalShape(f, again) {
		t.Fatal("recovery canonical framing changed command or binding")
	}
	ordinary := f
	ordinary.Kind = "apply"
	if equalShape(ordinary, f) {
		t.Fatal("ordinary replay silently equivalent to recovery proof request")
	}
}
