package wgpolicykernel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/platform/wgnative"
)

func preparedModel(t *testing.T) (*Driver, Target, *int, *string) {
	t.Helper()
	cfg, target := kernelTarget(t)
	r := targetRecord(target)
	r.Prepared = true
	writes := 0
	last := ""
	admitted, watch := false, false
	d := &Driver{cfg: cfg, names: derive(cfg), marker: marker{Owner: "88888888-8888-4888-8888-888888888888", IFBIndex: 22, Ready: true}, basePresent: true, targets: map[uint16]persistedTarget{2: r}, identity: func(context.Context) error { return nil }, boot: func() (int64, error) { return 100, nil }, saveBase: func(marker) error { return nil }, saveTarget: func(uint16, persistedTarget) error { return nil }, deleteTarget: func(uint16) error { return nil }}
	d.ready.Store(true)
	if e := d.publishTargets(); e != nil {
		t.Fatal(e)
	}
	d.run = func(ctx context.Context, request execRequest, g wgnative.MutationGuard) ([]byte, error) {
		if request.mutation {
			input := request.input
			if request.prepare != nil {
				var e error
				input, e = request.prepare()
				if e != nil {
					return nil, e
				}
			}
			if g == nil || g(ctx) != nil {
				return nil, ErrGuardDenied
			}
			writes++
			last = string(input)
			if strings.Contains(last, " admitted ") {
				admitted = strings.Contains(last, "add element")
			}
			for _, line := range strings.Split(last, "\n") {
				if strings.HasPrefix(line, "flush set ") && strings.HasSuffix(line, " watchdog") {
					watch = false
				}
				if strings.HasPrefix(line, "add element ") && strings.Contains(line, " watchdog ") {
					watch = true
				}
			}
			return nil, nil
		}
		switch request.tool {
		case "nft":
			if len(request.args) > 0 && request.args[len(request.args)-1] == "ruleset" {
				return []byte(`{"nftables":[]}`), nil
			}
			var a, w []any
			if admitted {
				a = []any{target.AddressIPv4.Addr().String()}
			}
			if watch {
				for _, name := range []string{cfg.Native.Name, d.names.IFB} {
					w = append(w, map[string]any{"elem": map[string]any{"val": name, "timeout": 5, "expires": 4}})
				}
			}
			return nftFixture(d, a, w), nil
		case "ip":
			b, _ := json.Marshal([]any{map[string]any{"ifname": d.names.IFB, "ifindex": 22, "ifalias": "apadana:" + d.marker.Owner, "linkinfo": map[string]any{"info_kind": "ifb"}, "flags": []string{"UP"}}})
			return b, nil
		case "tc":
			if request.args[len(request.args)-1] == "ffff:" {
				b, _ := json.Marshal(tcIngressFixture(d))
				return b, nil
			}
			up := false
			for _, arg := range request.args {
				up = up || arg == d.names.IFB
			}
			graph := tcFixture(d, target, up)
			var values any
			switch request.args[1] {
			case "qdisc":
				values = graph.qdisc
			case "class":
				values = graph.classes
			case "filter":
				values = graph.filters
			}
			b, _ := json.Marshal(values)
			return b, nil
		}
		return nil, ErrNative
	}
	return d, target, &writes, &last
}
func TestKernelUnchangedPolicyDoesNotWrite(t *testing.T) {
	d, target, writes, _ := preparedModel(t)
	changed, e := d.EnsurePolicy(context.Background(), target, func(context.Context) error { return nil })
	if e != nil || changed || *writes != 0 {
		t.Fatal("unchanged policy rewrote native state", e)
	}
	d.mu.Lock()
	_, e = d.EnsurePolicy(context.Background(), target, func(context.Context) error { return nil })
	d.mu.Unlock()
	if !errors.Is(e, ErrBusy) {
		t.Fatal("driver created unbounded waiter")
	}
}
func TestKernelWatchdogClipsActualInputAndRequiresGuard(t *testing.T) {
	for _, v := range []struct {
		name  string
		age   time.Duration
		guard bool
		ttl   time.Duration
		want  int
		err   error
	}{
		{"stale-sample", 5*time.Second + 1, true, 5 * time.Second, 0, ErrExpired},
		{"budget-exhausted", 3 * time.Second, true, 5 * time.Second, 0, ErrExpired},
		{"valid-full", 0, true, 5 * time.Second, 1, nil},
		{"valid-short", 0, true, time.Second, 1, nil},
		{"revoked", 0, false, 5 * time.Second, 0, ErrGuardDenied},
	} {
		t.Run(v.name, func(t *testing.T) {
			d, _, writes, last := preparedModel(t)
			d.boot = func() (int64, error) { return 100 + int64(v.age), nil }
			g := func(context.Context) error {
				if !v.guard {
					return errors.New("SYNTHETIC-SECRET-ERROR")
				}
				return nil
			}
			e := d.RenewWatchdog(context.Background(), ClockSample{100, 100}, v.ttl, g)
			if !errors.Is(e, v.err) || *writes != v.want {
				t.Fatal("renewal not clipped/denied", e)
			}
			if e == nil {
				want := "timeout 3000ms"
				if v.ttl == time.Second {
					want = "timeout 1000ms"
				}
				if !strings.Contains(*last, want) || strings.Contains(*last, "admitted") {
					t.Fatal("watchdog touched user policy or exceeded budget")
				}
			}
			if e != nil && strings.Contains(e.Error(), "SYNTHETIC") {
				t.Fatal("guard detail escaped")
			}
		})
	}
}
func TestKernelAdmitBlockAndExpiredClock(t *testing.T) {
	d, target, writes, _ := preparedModel(t)
	g := func(context.Context) error { return nil }
	if e := d.Admit(context.Background(), target, ClockSample{100, 100}, g); e != nil || *writes != 1 {
		t.Fatal("admission failed", e)
	}
	if e := d.Admit(context.Background(), target, ClockSample{100, 100}, g); e != nil || *writes != 1 {
		t.Fatal("unchanged admission rewritten", e)
	}
	if e := d.Block(context.Background(), target, g); e != nil || *writes != 2 {
		t.Fatal("block failed", e)
	}
	if e := d.Admit(context.Background(), target, ClockSample{100, -1}, g); !errors.Is(e, ErrExpired) || *writes != 2 {
		t.Fatal("invalid clock admitted", e)
	}
}

func TestKernelWatchdogNotStarvedByPolicyMutexAndCloseDenies(t *testing.T) {
	d, _, writes, _ := preparedModel(t)
	d.mu.Lock()
	e := d.RenewWatchdog(context.Background(), ClockSample{100, 100}, 5*time.Second, func(context.Context) error { return nil })
	d.mu.Unlock()
	if e != nil || *writes != 1 {
		t.Fatal("bulk policy mutex starved independent watchdog", e)
	}
	if e = d.Close(); e != nil {
		t.Fatal(e)
	}
	if e = d.RenewWatchdog(context.Background(), ClockSample{100, 100}, 5*time.Second, func(context.Context) error { return nil }); !errors.Is(e, ErrClosed) || *writes != 1 {
		t.Fatal("closed watchdog reopened", e)
	}
}

func TestKernelNegativeInterfaceClosurePreservesPeerAndAccountingScope(t *testing.T) {
	d, target, writes, last := preparedModel(t)
	g := func(context.Context) error { return nil }
	if e := d.Admit(context.Background(), target, ClockSample{100, 100}, g); e != nil {
		t.Fatal(e)
	}
	if e := d.RenewWatchdog(context.Background(), ClockSample{100, 100}, 5*time.Second, g); e != nil {
		t.Fatal(e)
	}
	d.mu.Lock()
	e := d.BlockInterface(context.Background(), g)
	d.mu.Unlock()
	if e != nil || *writes != 3 || *last != "flush set inet "+d.names.Table+" watchdog\n" {
		t.Fatal("negative closure touched broader state", e)
	}
	view, e := d.ObserveInterface(context.Background())
	if e != nil || view.WatchdogLive || view.AdmittedPeers != 1 || view.PreparedPeers != 1 {
		t.Fatal("closure deleted peer policy", e)
	}
}

func TestKernelRemovalUnknownMarkerResponseReconcilesWithoutReopen(t *testing.T) {
	d, target, _, _ := preparedModel(t)
	original := d.run
	d.run = func(ctx context.Context, r execRequest, g wgnative.MutationGuard) ([]byte, error) {
		if r.tool == "tc" && !r.mutation && r.args[len(r.args)-1] != "ffff:" {
			up := false
			for _, arg := range r.args {
				up = up || arg == d.names.IFB
			}
			graph := tcFixture(d, target, up)
			var values any
			switch r.args[1] {
			case "qdisc":
				values = []map[string]any{graph.qdisc[0]}
				if !up {
					values = append(values.([]map[string]any), map[string]any{"kind": "ingress", "handle": "ffff:"})
				}
			case "class", "filter":
				values = []any{}
			}
			b, _ := json.Marshal(values)
			return b, nil
		}
		return original(ctx, r, g)
	}
	deletes := 0
	d.deleteTarget = func(uint16) error {
		deletes++
		if deletes == 1 {
			return ErrStorage
		}
		return nil
	}
	g := func(context.Context) error { return nil }
	if e := d.RemovePolicy(context.Background(), target, g); e != ErrStorage {
		t.Fatal("unknown marker response not retained", e)
	}
	if _, e := d.EnsurePolicy(context.Background(), target, g); e != ErrConflict {
		t.Fatal("pending removal reopened", e)
	}
	if e := d.RemovePolicy(context.Background(), target, g); e != nil || deletes != 2 {
		t.Fatal("negative retry could not finish", e)
	}
	if e := d.RemovePolicy(context.Background(), target, g); e != nil || deletes != 2 {
		t.Fatal("historical absence reconcile repeated effects", e)
	}
}

func TestKernelWatchdogRenewalNeverDeletesALeaseThatMayHaveExpired(t *testing.T) {
	d, target, _, last := preparedModel(t)
	g := func(context.Context) error { return nil }
	if e := d.Admit(context.Background(), target, ClockSample{100, 100}, g); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := d.RenewWatchdog(context.Background(), ClockSample{100, 100}, 3*time.Second, g); e != nil {
			t.Fatal(e)
		}
		if strings.Contains(*last, "delete element") || !strings.HasPrefix(*last, "flush set inet "+d.names.Table+" watchdog\n") || strings.Count(*last, "add element inet "+d.names.Table+" watchdog") != 2 {
			t.Fatalf("renewal can fail on a lease that expired after the read: %q", *last)
		}
	}
}
