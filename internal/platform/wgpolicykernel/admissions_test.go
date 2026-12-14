package wgpolicykernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/wgnative"
)

type admissionsModel struct {
	d                          *Driver
	targets                    []Target
	set                        map[netip.Addr]int64
	nftReads, tcReads, ipReads int
	writes, saves              int
	input                      string
	watch                      bool
	boot                       int64
	failReadback, failWrite    bool
	failSave                   bool
	beforeMutation             func()
	events                     []string
}

func newAdmissionsModel(t *testing.T, count int) *admissionsModel {
	t.Helper()
	cfg, target := kernelTarget(t)
	cfg.Pool = netip.MustParsePrefix("10.41.0.0/16")
	m := &admissionsModel{set: map[netip.Addr]int64{}, watch: true, boot: 100}
	d := &Driver{cfg: cfg, names: derive(cfg), marker: marker{Owner: "88888888-8888-4888-8888-888888888888", IFBIndex: 22, Ready: true}, basePresent: true, targets: map[uint16]persistedTarget{}, identity: func(context.Context) error { return nil }, boot: func() (int64, error) { return m.boot, nil }, saveBase: func(marker) error { return nil }, deleteTarget: func(uint16) error { return nil }}
	m.d = d
	d.saveTarget = func(_ uint16, _ persistedTarget) error {
		m.saves++
		m.events = append(m.events, "save")
		if m.failSave {
			return ErrStorage
		}
		return nil
	}
	for i := 0; i < count; i++ {
		s := target.Policy.Spec()
		s.ResourceID = fmt.Sprintf("%08x-3333-4333-8333-333333333333", i+1)
		s.UserID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", i+1)
		s.Lifetime = fmt.Sprintf("%08x-4444-4444-8444-444444444444", i+1)
		p, e := wgpolicy.New(s)
		if e != nil {
			t.Fatal(e)
		}
		host := i + 2
		v := Target{Policy: p, AddressIPv4: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 41, byte(host >> 8), byte(host)}), 32)}
		m.targets = append(m.targets, v)
		r := targetRecord(v)
		r.Prepared = true
		d.targets[uint16(host)] = r
	}
	d.ready.Store(true)
	if e := d.publishTargets(); e != nil {
		t.Fatal(e)
	}
	d.run = func(ctx context.Context, r execRequest, guard wgnative.MutationGuard) ([]byte, error) {
		if r.mutation {
			if m.beforeMutation != nil {
				m.beforeMutation()
			}
			input := r.input
			if r.prepare != nil {
				var e error
				input, e = r.prepare()
				if e != nil {
					return nil, e
				}
			}
			if guard == nil || guard(ctx) != nil {
				return nil, ErrGuardDenied
			}
			if r.tool != "nft" {
				t.Fatal("batch wrote non-nft state")
			}
			m.writes++
			m.input = string(input)
			m.events = append(m.events, "nft")
			for _, line := range strings.Split(strings.TrimSpace(m.input), "\n") {
				f := strings.Fields(line)
				if len(f) < 8 || f[1] != "element" || f[3] != d.names.Table || f[4] != "admitted" {
					t.Fatal("batch input escaped its owned typed set")
				}
				addr, e := netip.ParseAddr(f[6])
				if e != nil {
					t.Fatal("batch generated non-address expression")
				}
				if f[0] == "delete" {
					delete(m.set, addr)
				} else if f[0] == "add" {
					ttl := int64(-1)
					if len(f) > 8 {
						ms, e := strconv.ParseInt(strings.TrimSuffix(f[8], "ms"), 10, 64)
						if e != nil || f[7] != "timeout" || ms <= 0 {
							t.Fatal("unsafe account timeout")
						}
						ttl = ms / 1000
					}
					m.set[addr] = ttl
				} else {
					t.Fatal("unknown batch action")
				}
			}
			if m.failWrite {
				return nil, ErrNative
			}
			return nil, nil
		}
		switch r.tool {
		case "nft":
			m.nftReads++
			if m.failReadback && m.writes > 0 {
				return []byte(`{"nftables":[]}`), nil
			}
			var a, w []any
			for addr, ttl := range m.set {
				if ttl < 0 {
					a = append(a, addr.String())
				} else {
					a = append(a, map[string]any{"elem": map[string]any{"val": addr.String(), "timeout": ttl, "expires": ttl}})
				}
			}
			if m.watch {
				for _, name := range []string{cfg.Native.Name, d.names.IFB} {
					w = append(w, map[string]any{"elem": map[string]any{"val": name, "timeout": 5, "expires": 4}})
				}
			}
			return nftFixture(d, a, w), nil
		case "ip":
			m.ipReads++
			b, _ := json.Marshal([]any{map[string]any{"ifname": d.names.IFB, "ifindex": 22, "ifalias": "apadana:" + d.marker.Owner, "linkinfo": map[string]any{"info_kind": "ifb"}, "flags": []string{"UP"}}})
			return b, nil
		case "tc":
			m.tcReads++
			if r.args[len(r.args)-1] == "ffff:" {
				b, _ := json.Marshal(tcIngressFixture(d))
				return b, nil
			}
			up := r.args[4] == d.names.IFB
			var graph tcGraph
			for i, target := range m.targets {
				g := tcFixture(d, target, up)
				if i == 0 {
					graph = g
				} else {
					graph.qdisc = append(graph.qdisc, g.qdisc[1])
					graph.classes = append(graph.classes, g.classes...)
					graph.filters = append(graph.filters, g.filters...)
				}
			}
			var v any
			switch r.args[1] {
			case "qdisc":
				v = graph.qdisc
			case "class":
				v = graph.classes
			case "filter":
				v = graph.filters
			}
			b, _ := json.Marshal(v)
			return b, nil
		}
		return nil, ErrNative
	}
	return m
}

func admissionAllow(context.Context) error { return nil }

func TestKernelBatchAdmissions200UsesOneTransactionAndConstantInventory(t *testing.T) {
	m := newAdmissionsModel(t, 200)
	allowed := make([]bool, len(m.targets))
	for i := range allowed {
		allowed[i] = i%2 == 0
	}
	r, e := m.d.ReconcileAdmissions(context.Background(), m.targets, allowed, ClockSample{100, 100}, admissionAllow)
	if e != nil || r.Targets != 200 || r.Allowed != 100 || r.Changed != 100 || !r.WatchdogLive || m.writes != 1 || m.nftReads != 2 || m.tcReads != 7 || m.ipReads != 1 || len(m.set) != 100 {
		t.Fatal("batch did not keep inventory/transaction work constant", r, e, m.nftReads, m.tcReads, m.ipReads)
	}
	if strings.Contains(m.input, "watchdog") || strings.Contains(m.input, "flush") {
		t.Fatal("account batch altered independent/global gate")
	}
	saves := m.saves
	m.nftReads, m.tcReads, m.ipReads = 0, 0, 0
	r, e = m.d.ReconcileAdmissions(context.Background(), m.targets, allowed, ClockSample{100, 100}, admissionAllow)
	if e != nil || r.Changed != 0 || m.writes != 1 || m.saves != saves || m.nftReads != 1 || m.tcReads != 0 || m.ipReads != 0 {
		t.Fatal("unchanged cycle rewrote policies or reread inventory per peer", r, e, m.nftReads, m.tcReads, m.ipReads)
	}
	full := func(why string) {
		t.Helper()
		m.nftReads, m.tcReads, m.ipReads = 0, 0, 0
		if r, e = m.d.ReconcileAdmissions(context.Background(), m.targets, allowed, ClockSample{100, 100}, admissionAllow); e != nil || r.Allowed != 100 || m.nftReads != 1 || m.tcReads != 7 || m.ipReads != 1 {
			t.Fatal(why, r, e, m.nftReads, m.tcReads, m.ipReads)
		}
		m.nftReads, m.tcReads, m.ipReads = 0, 0, 0
		if r, e = m.d.ReconcileAdmissions(context.Background(), m.targets, allowed, ClockSample{100, 100}, admissionAllow); e != nil || m.nftReads != 1 || m.tcReads != 0 || m.ipReads != 0 {
			t.Fatal(why+": next cycle not light", r, e, m.nftReads, m.tcReads, m.ipReads)
		}
	}
	m.d.shapingChecked.Store(time.Now().Add(-fullShapingCheck).UnixNano())
	full("interval did not verify shaping")
	m.d.VerifyNext()
	full("restore did not verify shaping")
	failure := errors.New("apply")
	m.d.checkAfter(&failure)
	full("apply error was not followed by a full check")
}

func TestKernelBatchAdmissionsRejectDuplicatesAndCloseOnlyUnreadyPeers(t *testing.T) {
	for _, kind := range []string{"duplicate", "changed-policy", "pending", "removing", "previous", "different-first", "too-many"} {
		t.Run(kind, func(t *testing.T) {
			m := newAdmissionsModel(t, 2)
			targets, allowed := append([]Target(nil), m.targets...), []bool{true, true}
			r := m.d.targets[2]
			switch kind {
			case "duplicate":
				targets[1] = targets[0]
			case "changed-policy":
				s := targets[0].Policy.Spec()
				s.Revision++
				targets[0].Policy, _ = wgpolicy.New(s)
			case "pending":
				r.Prepared = false
			case "removing":
				r.Removing = true
			case "previous":
				copy := r
				r.Previous = &copy
			case "different-first":
				targets[0].FirstObservedUnix = 99
			case "too-many":
				targets, allowed = make([]Target, maxPeers+1), make([]bool, maxPeers+1)
			}
			m.d.targets[2] = r
			_, e := m.d.ReconcileAdmissions(context.Background(), targets, allowed, ClockSample{100, 100}, admissionAllow)
			if kind == "duplicate" || kind == "too-many" || kind == "different-first" {
				if e == nil || m.writes != 0 || m.saves != 0 || m.nftReads != 0 {
					t.Fatal("invalid inventory admitted/adopted or performed native work", e)
				}
				return
			}
			if e != nil {
				t.Fatal("one unready peer closed the interface", e)
			}
			if _, ok := m.set[m.targets[0].AddressIPv4.Addr()]; ok {
				t.Fatal("an unready peer was admitted")
			}
			if _, ok := m.set[m.targets[1].AddressIPv4.Addr()]; !ok {
				t.Fatal("an unready peer kept a ready peer closed")
			}
		})
	}
}

func (m *admissionsModel) expiry(t *testing.T, mode string, deadline, first int64) {
	t.Helper()
	s := m.targets[0].Policy.Spec()
	s.ExpiryMode, s.DeadlineUnix = mode, deadline
	if mode == "first_connection" {
		s.FirstObservedDays = 1
	}
	p, e := wgpolicy.New(s)
	if e != nil {
		t.Fatal(e)
	}
	m.targets[0].Policy, m.targets[0].FirstObservedUnix = p, first
	r := targetRecord(m.targets[0])
	r.Prepared = true
	m.d.targets[2] = r
}

func TestKernelBatchAdmissionsFirstUsePersistsThenNarrowsOnce(t *testing.T) {
	m := newAdmissionsModel(t, 1)
	m.expiry(t, "first_connection", 0, 0)
	m.set[m.targets[0].AddressIPv4.Addr()] = -1
	r := m.d.targets[2]
	r.Admitted = true
	m.d.targets[2] = r
	m.targets[0].FirstObservedUnix = 99
	result, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{100, 100}, admissionAllow)
	if e != nil || result.Changed != 1 || m.d.targets[2].First != 99 || m.saves != 1 || len(m.events) != 2 || m.events[0] != "save" || m.events[1] != "nft" || !strings.Contains(m.input, "timeout 86397000ms") {
		t.Fatal("first-use did not persist and narrow once", result, e, m.events)
	}
	_, e = m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{101, 100}, admissionAllow)
	if e != nil || m.writes != 1 || m.saves != 1 {
		t.Fatal("first-use or finite timeout was refreshed on unchanged cycle", e)
	}
	m.targets[0].FirstObservedUnix++
	if _, e = m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{101, 100}, admissionAllow); e != nil || m.d.targets[2].First != 99 {
		t.Fatal("first-use epoch was extended", e)
	}
	if _, ok := m.set[m.targets[0].AddressIPv4.Addr()]; ok {
		t.Fatal("a peer with an extended first-use stayed admitted")
	}
}

func TestKernelBatchAdmissionsExpiryAndWatchdogStayClosed(t *testing.T) {
	for _, kind := range []string{"expired", "near-expiry", "watchdog-absent"} {
		t.Run(kind, func(t *testing.T) {
			m := newAdmissionsModel(t, 1)
			want := 0
			if kind == "watchdog-absent" {
				m.watch = false
				want = 1
			} else {
				deadline := int64(99)
				if kind == "near-expiry" {
					deadline = 102
				}
				m.expiry(t, "fixed", deadline, 0)
				m.set[m.targets[0].AddressIPv4.Addr()] = 1
			}
			r, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{100, 100}, admissionAllow)
			if e != nil || r.Allowed != want || r.WatchdogLive != m.watch || strings.Contains(m.input, "watchdog") {
				t.Fatal("expiry/watchdog boundary bypassed", r, e)
			}
		})
	}
}

func TestKernelBatchAdmissionsFaultsNeverClaimSuccess(t *testing.T) {
	for _, kind := range []string{"nil-guard", "revoked-before-start", "write-uncertain", "bad-readback", "first-save", "stale-clock", "identity"} {
		t.Run(kind, func(t *testing.T) {
			m := newAdmissionsModel(t, 1)
			g := wgnative.MutationGuard(admissionAllow)
			stamp := ClockSample{100, 100}
			valid := true
			switch kind {
			case "nil-guard":
				g = nil
			case "revoked-before-start":
				m.beforeMutation = func() { valid = false }
				g = func(context.Context) error {
					if !valid {
						return errors.New("SYNTHETIC-SECRET")
					}
					return nil
				}
			case "write-uncertain":
				m.failWrite = true
			case "bad-readback":
				m.failReadback = true
			case "first-save":
				m.expiry(t, "first_connection", 0, 0)
				m.targets[0].FirstObservedUnix = 99
				m.failSave = true
			case "stale-clock":
				m.boot += int64(6 * time.Second)
			case "identity":
				m.d.identity = func(context.Context) error { return ErrIdentity }
			}
			r, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, stamp, g)
			if e == nil || r != (AdmissionResult{}) || strings.Contains(e.Error(), "SYNTHETIC") || kind == "revoked-before-start" && m.writes != 0 || kind == "first-save" && m.writes != 0 {
				t.Fatal("uncertain/denied state claimed success", r, e)
			}
		})
	}
}

func TestKernelBatchAdmissionsOrderingAndIndependentRenewal(t *testing.T) {
	m := newAdmissionsModel(t, 3)
	targets := []Target{m.targets[2], m.targets[0], m.targets[1]}
	if _, e := m.d.ReconcileAdmissions(context.Background(), targets, []bool{true, true, true}, ClockSample{100, 100}, admissionAllow); e != nil {
		t.Fatal(e)
	}
	if strings.Index(m.input, "10.41.0.2") > strings.Index(m.input, "10.41.0.3") || strings.Index(m.input, "10.41.0.3") > strings.Index(m.input, "10.41.0.4") {
		t.Fatal("batch depended on caller/map ordering")
	}
	d, _, _, _ := preparedModel(t)
	d.mu.Lock()
	e := d.RenewWatchdog(context.Background(), ClockSample{100, 100}, 5*time.Second, admissionAllow)
	d.mu.Unlock()
	if e != nil {
		t.Fatal("policy batch mutex blocked independent watchdog", e)
	}
}

func TestKernelBatchAdmissionsUncertainEffectsReconcileWithoutRepeating(t *testing.T) {
	m := newAdmissionsModel(t, 1)
	m.failWrite = true
	if _, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{100, 100}, admissionAllow); !errors.Is(e, ErrNative) || m.writes != 1 || m.saves != 0 {
		t.Fatal("uncertain kernel effect claimed durable acceptance", e)
	}
	m.failWrite = false
	r, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{100, 100}, admissionAllow)
	if e != nil || r.Allowed != 1 || r.Changed != 0 || m.writes != 1 || m.saves != 1 {
		t.Fatal("matching actual effect was repeated or not durably reconciled", r, e)
	}
}

func TestKernelBatchAdmissionsFirstUseSaveUncertaintyRetriesBeforeNFT(t *testing.T) {
	m := newAdmissionsModel(t, 1)
	m.expiry(t, "first_connection", 0, 0)
	m.set[m.targets[0].AddressIPv4.Addr()] = -1
	r := m.d.targets[2]
	r.Admitted = true
	m.d.targets[2] = r
	m.targets[0].FirstObservedUnix = 99
	m.failSave = true
	if _, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{100, 100}, admissionAllow); !errors.Is(e, ErrStorage) || m.writes != 0 || !m.d.targets[2].firstPending {
		t.Fatal("uncertain first-use save permitted a native effect", e)
	}
	if e := m.d.Admit(context.Background(), m.targets[0], ClockSample{100, 100}, admissionAllow); !errors.Is(e, ErrConflict) {
		t.Fatal("legacy admission bypassed unresolved first-use persistence", e)
	}
	m.failSave = false
	m.events = nil
	if _, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true}, ClockSample{100, 100}, admissionAllow); e != nil || m.saves != 2 || m.writes != 1 || m.d.targets[2].firstPending || len(m.events) != 2 || m.events[0] != "save" || m.events[1] != "nft" {
		t.Fatal("retry skipped first-use durability or changed its instant", e, m.events)
	}
}

func TestKernelAdmissionsCloseOnlyTheOmittedPeer(t *testing.T) {
	m := newAdmissionsModel(t, 2)
	if _, e := m.d.ReconcileAdmissions(context.Background(), m.targets, []bool{true, true}, ClockSample{100, 100}, admissionAllow); e != nil {
		t.Fatal(e)
	}
	result, e := m.d.ReconcileAdmissions(context.Background(), m.targets[:1], []bool{true}, ClockSample{100, 100}, admissionAllow)
	if e != nil {
		t.Fatal(e)
	}
	first, second := m.targets[0].AddressIPv4.Addr(), m.targets[1].AddressIPv4.Addr()
	if _, ok := m.set[first]; !ok || result.Allowed != 1 {
		t.Fatal("a pending peer closed the admitted peer")
	}
	if _, ok := m.set[second]; ok {
		t.Fatal("the omitted peer stayed admitted")
	}
	if m.d.targets[3].Admitted {
		t.Fatal("the omitted peer is still recorded as admitted")
	}
}

func TestShapingChangeOrFailedEffectNeedsAFullCheck(t *testing.T) {
	fail := false
	d := &Driver{identity: func(context.Context) error { return nil }, run: func(_ context.Context, r execRequest, _ wgnative.MutationGuard) ([]byte, error) {
		if fail {
			return nil, ErrVerify
		}
		return nil, nil
	}}
	if e := d.effect(context.Background(), execRequest{tool: "nft"}, admissionAllow); e != nil || d.shapingDirty.Load() {
		t.Fatal("firewall change marked shaping", e)
	}
	if e := d.effect(context.Background(), execRequest{tool: "tc"}, admissionAllow); e != nil || !d.shapingDirty.Load() {
		t.Fatal("shaping change not marked", e)
	}
	d.shapingDirty.Store(false)
	fail = true
	if e := d.effect(context.Background(), execRequest{tool: "nft"}, admissionAllow); e == nil || !d.shapingDirty.Load() {
		t.Fatal("failed effect not marked", e)
	}
}
