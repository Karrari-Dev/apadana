package panelapi

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/wgservice"
)

type gateRig struct {
	stamps  wgservice.ProtocolStamps
	readErr error
	reads   int
	pushErr map[string]error
	pushed  []string
}

func (r *gateRig) step(g *pushGate, now time.Time) []string {
	r.pushed = nil
	g.run(context.Background(), now, func(context.Context) (wgservice.ProtocolStamps, error) {
		r.reads++
		return r.stamps, r.readErr
	}, func(_ context.Context, p string) error {
		r.pushed = append(r.pushed, p)
		return r.pushErr[p]
	})
	return r.pushed
}

func TestPushGateOnlyOnChangeAndRepair(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	r := &gateRig{stamps: wgservice.ProtocolStamps{OpenVPN: "o1", Ocserv: "c1", L2TP: "l1"}, pushErr: map[string]error{}}
	g := newPushGate()
	all := []string{"anyconnect", "l2tp", "openvpn"}
	if got := r.step(g, t0); !reflect.DeepEqual(got, all) {
		t.Fatalf("first pass pushed %v", got)
	}
	for i := 1; i < 30; i++ {
		if got := r.step(g, t0.Add(time.Duration(i)*time.Second)); len(got) != 0 {
			t.Fatalf("unchanged pass %d pushed %v", i, got)
		}
	}
	if r.reads != 15 {
		t.Fatalf("stamp read %d times in 30 s, want 15", r.reads)
	}
	if got := r.step(g, t0.Add(30*time.Second)); !reflect.DeepEqual(got, all) {
		t.Fatalf("repair pass pushed %v", got)
	}

	r.stamps.L2TP = "l2"
	if got := r.step(g, t0.Add(31*time.Second)); len(got) != 0 {
		t.Fatalf("between reads pushed %v", got)
	}
	if got := r.step(g, t0.Add(32*time.Second)); !reflect.DeepEqual(got, []string{"l2tp"}) {
		t.Fatalf("change pushed %v", got)
	}
	if got := r.step(g, t0.Add(34*time.Second)); len(got) != 0 {
		t.Fatalf("after change pushed %v", got)
	}
}

func TestPushGateFailuresRetry(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	r := &gateRig{stamps: wgservice.ProtocolStamps{OpenVPN: "o1", Ocserv: "c1", L2TP: "l1"}, pushErr: map[string]error{"openvpn": errors.New("node")}}
	g := newPushGate()
	r.step(g, t0)
	if got := r.step(g, t0.Add(time.Second)); !reflect.DeepEqual(got, []string{"openvpn"}) {
		t.Fatalf("failed push not retried: %v", got)
	}
	delete(r.pushErr, "openvpn")
	if got := r.step(g, t0.Add(2*time.Second)); len(got) != 0 {
		t.Fatalf("retried before deadline: %v", got)
	}
	if got := r.step(g, t0.Add(3*time.Second)); !reflect.DeepEqual(got, []string{"openvpn"}) {
		t.Fatalf("recovery did not retry: %v", got)
	}
	if got := r.step(g, t0.Add(4*time.Second)); len(got) != 0 {
		t.Fatalf("after recovery pushed %v", got)
	}

	r.readErr = errors.New("pg")
	if got := r.step(g, t0.Add(6*time.Second)); len(got) != 3 {
		t.Fatalf("unreadable stamp pushed %v", got)
	}
	r.readErr = nil
	if got := r.step(g, t0.Add(8*time.Second)); len(got) != 3 {
		t.Fatalf("first readable stamp after failure pushed %v", got)
	}
	if got := r.step(g, t0.Add(10*time.Second)); len(got) != 0 {
		t.Fatalf("steady pushed %v", got)
	}

	if got := r.step(g, t0.Add(-time.Hour)); len(got) != 3 {
		t.Fatalf("clock step pushed %v", got)
	}
}
