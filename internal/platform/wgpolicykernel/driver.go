package wgpolicykernel

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/wgnative"
)

type linkInfo struct {
	Index       int
	Alias, Kind string
	Up          bool
}

func (d *Driver) ifbLink(ctx context.Context) (linkInfo, bool, error) {
	raw, e := d.read(ctx, "ip", "-j", "-d", "link", "show")
	if e != nil {
		return linkInfo{}, false, e
	}
	items, e := tcList(raw)
	if e != nil {
		return linkInfo{}, false, e
	}
	for _, m := range items {
		if m["ifname"] != d.names.IFB {
			continue
		}
		i, ok := integer(m["ifindex"])
		if !ok || i < 1 || i > 2147483647 {
			return linkInfo{}, false, ErrVerify
		}
		alias, _ := m["ifalias"].(string)
		kind, _ := obj(m, "linkinfo")["info_kind"].(string)
		flags, _ := m["flags"].([]any)
		up := false
		for _, v := range flags {
			up = up || v == "UP"
		}
		return linkInfo{int(i), alias, kind, up}, true, nil
	}
	return linkInfo{}, false, nil
}
func (d *Driver) EnsureInterface(ctx context.Context, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return e
	}
	defer leave()
	if !d.watchMu.TryLock() {
		return ErrBusy
	}
	defer d.watchMu.Unlock()
	d.ready.Store(false)
	if e = d.noOffload(ctx); e != nil {
		return e
	}
	exists, e := d.nftExists(ctx)
	if e != nil {
		return e
	}
	link, hasLink, e := d.ifbLink(ctx)
	if e != nil {
		return e
	}
	wg, e := d.tcRead(ctx, d.cfg.Native.Name)
	if e != nil {
		return e
	}
	if !d.basePresent {
		if exists || hasLink || !emptyTC(wg) {
			return ErrConflict
		}
		if e = d.saveBase(d.marker); e != nil {
			return e
		}
		d.basePresent = true
	}
	if exists {
		state, readErr := d.nftRead(ctx)
		if readErr != nil {
			return readErr
		}
		if len(state.watch) > 0 {
			if e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, input: []byte("flush set inet " + d.names.Table + " watchdog\n")}, g); e != nil {
				return e
			}
			state, readErr = d.nftRead(ctx)
			if readErr != nil {
				return readErr
			}
			if len(state.watch) != 0 {
				return ErrVerify
			}
		}
	} else {
		if e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, input: d.nftBase()}, g); e != nil {
			return e
		}
		if _, e = d.nftRead(ctx); e != nil {
			return e
		}
	}
	if hasLink {
		if link.Kind != "ifb" || d.marker.IFBIndex != 0 && link.Index != d.marker.IFBIndex || link.Alias != "" && link.Alias != "apadana:"+d.marker.Owner {
			return ErrConflict
		}
		if link.Alias == "" && d.marker.Ready {
			return ErrConflict
		}
	} else {
		if d.marker.IFBIndex != 0 {
			return ErrConflict
		}
		if e = d.effect(ctx, execRequest{tool: "ip", args: []string{"link", "add", "name", d.names.IFB, "type", "ifb"}}, g); e != nil {
			return e
		}
	}
	if link.Alias != "apadana:"+d.marker.Owner {
		if e = d.effect(ctx, execRequest{tool: "ip", args: []string{"link", "set", "dev", d.names.IFB, "alias", "apadana:" + d.marker.Owner}}, g); e != nil {
			return e
		}
	}
	link, hasLink, e = d.ifbLink(ctx)
	if e != nil || !hasLink || link.Kind != "ifb" || link.Alias != "apadana:"+d.marker.Owner {
		return ErrVerify
	}
	d.marker.IFBIndex = link.Index
	d.ifbIndex.Store(int64(link.Index))
	if e = d.saveBase(d.marker); e != nil {
		return e
	}
	for _, dev := range []struct {
		name string
		up   bool
	}{{d.cfg.Native.Name, false}, {d.names.IFB, true}} {
		graph, e := d.tcRead(ctx, dev.name)
		if e != nil {
			return e
		}
		if emptyTC(graph) {
			if e = d.rootTC(ctx, dev.name, g); e != nil {
				return e
			}
		} else if e = d.verifyTC(graph, dev.up, false); e != nil {
			return e
		}
	}
	wg, e = d.tcRead(ctx, d.cfg.Native.Name)
	if e != nil {
		return e
	}
	hasIngress := false
	for _, q := range wg.qdisc {
		hasIngress = hasIngress || q["kind"] == "ingress"
	}
	if !hasIngress {
		if e = d.tcMutation(ctx, g, "qdisc", "add", "dev", d.cfg.Native.Name, "handle", "ffff:", "ingress"); e != nil {
			return e
		}
	}
	redirect, e := d.ingressRead(ctx)
	if e != nil {
		return e
	}
	if !redirect {
		if e = d.tcMutation(ctx, g, "filter", "add", "dev", d.cfg.Native.Name, "parent", "ffff:", "protocol", "all", "pref", "1", "handle", "1", "matchall", "action", "mirred", "egress", "redirect", "dev", d.names.IFB); e != nil {
			return e
		}
	}
	if !link.Up {
		if e = d.effect(ctx, execRequest{tool: "ip", args: []string{"link", "set", "dev", d.names.IFB, "up"}}, g); e != nil {
			return e
		}
	}
	if _, e = d.observe(ctx, true); e != nil {
		return e
	}
	d.marker.Ready = true
	if e = d.saveBase(d.marker); e != nil {
		return e
	}
	d.ready.Store(true)
	return nil
}
func (d *Driver) observe(ctx context.Context, complete bool) (Observation, error) {
	out, _, e := d.observeState(ctx, complete)
	return out, e
}

const fullShapingCheck = 30 * time.Second

func (d *Driver) VerifyNext() {
	if d != nil {
		d.shapingDirty.Store(true)
	}
}

func (d *Driver) checkAfter(failure *error) {
	if *failure != nil {
		d.shapingDirty.Store(true)
	}
}

func (d *Driver) admissionState(ctx context.Context) (Observation, nftState, error) {
	checked := d.shapingChecked.Load()
	if d.shapingDirty.Load() || checked == 0 || time.Since(time.Unix(0, checked)) >= fullShapingCheck {
		return d.observeState(ctx, true)
	}
	var out Observation
	state, e := d.nftRead(ctx)
	if e != nil {
		return out, nftState{}, e
	}
	if e = d.validateAdmissions(state); e != nil {
		return out, nftState{}, e
	}
	out.Ready = true
	out.WatchdogLive = state.watch[d.cfg.Native.Name] > 0 && state.watch[d.names.IFB] > 0
	for _, r := range d.targets {
		if r.Prepared {
			out.PreparedPeers++
		}
	}
	out.AdmittedPeers = len(state.admitted)
	return out, state, nil
}

func (d *Driver) observeState(ctx context.Context, complete bool) (Observation, nftState, error) {
	var out Observation
	started := time.Now()
	dirty := d.shapingDirty.Load()
	state, e := d.nftRead(ctx)
	if e != nil {
		return out, nftState{}, e
	}
	if e = d.validateAdmissions(state); e != nil {
		return out, nftState{}, e
	}
	link, present, e := d.ifbLink(ctx)
	if e != nil {
		return out, nftState{}, e
	}
	if !present || link.Index != d.marker.IFBIndex || link.Kind != "ifb" || link.Alias != "apadana:"+d.marker.Owner || !link.Up {
		return out, nftState{}, ErrIdentity
	}
	for _, dev := range []struct {
		name string
		up   bool
	}{{d.cfg.Native.Name, false}, {d.names.IFB, true}} {
		graph, e := d.tcRead(ctx, dev.name)
		if e != nil {
			return out, nftState{}, e
		}
		if e = d.verifyTC(graph, dev.up, complete); e != nil {
			return out, nftState{}, e
		}
	}
	redirect, e := d.ingressRead(ctx)
	if e != nil || !redirect {
		return out, nftState{}, ErrVerify
	}
	out.Ready = true
	out.WatchdogLive = state.watch[d.cfg.Native.Name] > 0 && state.watch[d.names.IFB] > 0
	for _, r := range d.targets {
		if r.Prepared {
			out.PreparedPeers++
		}
	}
	out.AdmittedPeers = len(state.admitted)
	if complete {
		d.shapingChecked.Store(started.UnixNano())
		if dirty {
			d.shapingDirty.CompareAndSwap(true, false)
		}
	}
	return out, state, nil
}
func (d *Driver) ObserveInterface(ctx context.Context) (Observation, error) {
	leave, e := d.enter(ctx, nil, false)
	if e != nil {
		return Observation{}, e
	}
	defer leave()
	if !d.basePresent {
		return Observation{}, nil
	}
	if e = d.noOffload(ctx); e != nil {
		return Observation{}, e
	}
	return d.observe(ctx, true)
}
func (d *Driver) useFastSaves() func() {
	if d == nil || d.saveFast == nil || d.flushDir == nil {
		return func() {}
	}
	saved := d.saveTarget
	d.saveTarget = d.saveFast
	return func() { d.saveTarget = saved }
}

func (d *Driver) flushSaves() error {
	if d == nil || d.flushDir == nil {
		return nil
	}
	return d.flushDir()
}

func (d *Driver) EnsurePolicy(ctx context.Context, t Target, g wgnative.MutationGuard) (_ bool, failure error) {
	defer d.checkAfter(&failure)
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return false, e
	}
	defer leave()
	return d.ensurePolicyLocked(ctx, t, g, true, false, false)
}

func (d *Driver) PrepareTargets(ctx context.Context, targets []Target, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	if len(targets) < 1 || len(targets) > maxPeers {
		return ErrInvalid
	}
	began := time.Now()
	var marks []string
	mark := func(name string) {
		marks = append(marks, fmt.Sprintf("%s=%s", name, time.Since(began).Round(time.Millisecond)))
	}
	defer func() {
		log.Printf("wireguard kernel prepare peers=%d %s", len(targets), strings.Join(marks, " "))
	}()
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return e
	}
	defer leave()
	mark("lock")
	if !d.marker.Ready {
		return ErrVerify
	}
	restore := d.useFastSaves()
	defer restore()
	if _, e = d.observe(ctx, true); e != nil {
		return e
	}
	mark("observe")
	devices := []struct {
		name string
		up   bool
	}{{d.cfg.Native.Name, false}, {d.names.IFB, true}}
	present := make([]tcPresence, len(devices))
	for i, dev := range devices {
		graph, readErr := d.tcRead(ctx, dev.name)
		if readErr != nil {
			return readErr
		}
		present[i] = presence(graph)
	}
	mark("reads")
	settled := make(map[uint16]bool, len(targets))
	for _, t := range targets {
		n, targetErr := d.target(t)
		if targetErr != nil {
			continue
		}
		old, exists := d.targets[n]
		finite := speed(t) > 0
		if exists && !old.Removing && old.Prepared && sameTarget(old, t) && present[0].complete(n) == finite && present[1].complete(n) == finite {
			settled[n] = true
		}
	}
	if len(settled) == len(targets) {
		return nil
	}
	admitted, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	var held strings.Builder
	for _, t := range targets {
		if n, targetErr := d.target(t); targetErr == nil && settled[n] {
			continue
		}
		if _, ok := admitted.admitted[t.AddressIPv4.Addr()]; ok {
			fmt.Fprintf(&held, "delete element inet %s admitted { %s }\n", d.names.Table, t.AddressIPv4.Addr())
		}
	}
	if held.Len() > 0 {
		if e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, input: []byte(held.String())}, g); e != nil {
			return e
		}
		check, readErr := d.nftRead(ctx)
		if readErr != nil {
			return readErr
		}
		for _, t := range targets {
			if n, targetErr := d.target(t); targetErr == nil && settled[n] {
				continue
			}
			if _, present := check.admitted[t.AddressIPv4.Addr()]; present {
				return ErrVerify
			}
		}
	}
	owners := make(map[string]uint16, len(d.targets))
	for n, r := range d.targets {
		known, decodeErr := decodeRecord(r)
		if decodeErr != nil {
			return decodeErr
		}
		owners[known.Policy.Spec().ResourceID] = n
	}
	type change struct {
		n      uint16
		t      Target
		record persistedTarget
	}
	changes := make([]change, 0, len(targets))
	seen := make(map[uint16]bool, len(targets))
	for _, t := range targets {
		n, targetErr := d.target(t)
		if targetErr != nil {
			return targetErr
		}
		if seen[n] {
			return ErrConflict
		}
		seen[n] = true
		finite := speed(t) > 0
		ready := present[0].complete(n) == finite && present[1].complete(n) == finite
		old, exists := d.targets[n]
		if exists {
			if old.Removing {
				return ErrConflict
			}
			previous, decodeErr := decodeRecord(old)
			if decodeErr != nil {
				return decodeErr
			}
			a, b := previous.Policy.Spec(), t.Policy.Spec()
			if a.ResourceID != b.ResourceID || a.Generation != b.Generation || a.UserID != b.UserID || a.MeterEpoch != b.MeterEpoch || a.Lifetime != b.Lifetime || b.Revision < a.Revision || b.Revision == a.Revision && previous.Policy.Digest() != t.Policy.Digest() || old.First != 0 && old.First != t.FirstObservedUnix {
				return ErrConflict
			}
			if sameTarget(old, t) && old.Prepared && ready {
				continue
			}
		}
		if owner, taken := owners[t.Policy.Spec().ResourceID]; taken && owner != n {
			return ErrConflict
		}
		if !exists && len(d.targets) >= maxPeers {
			return ErrConflict
		}
		record := targetRecord(t)
		if exists {
			copy := old
			copy.Previous = nil
			record.Previous = &copy
		}
		if e = d.saveTarget(n, record); e != nil {
			return e
		}
		d.targets[n] = record
		owners[t.Policy.Spec().ResourceID] = n
		changes = append(changes, change{n, t, record})
	}
	mark("records")
	if len(changes) == 0 {
		return d.flushSaves()
	}
	if e = d.publishTargets(); e != nil {
		return e
	}
	for i, dev := range devices {
		var script bytes.Buffer
		for _, c := range changes {
			speedScript(&script, dev.name, dev.up, c.n, c.t, present[i])
		}
		if script.Len() == 0 {
			continue
		}
		if e = d.effect(ctx, execRequest{tool: "tc", args: []string{"-batch", "-"}, input: script.Bytes()}, g); e != nil {
			return e
		}
	}
	mark("tc")
	for _, c := range changes {
		c.record.Prepared = true
		d.targets[c.n] = c.record
	}
	if _, e = d.observe(ctx, true); e != nil {
		for _, c := range changes {
			c.record.Prepared = false
			d.targets[c.n] = c.record
			_ = d.saveTarget(c.n, c.record)
		}
		_ = d.flushSaves()
		return e
	}
	for _, c := range changes {
		c.record.Prepared = true
		c.record.Previous = nil
		d.targets[c.n] = c.record
		if e = d.saveTarget(c.n, c.record); e != nil {
			return e
		}
	}
	mark("verify")
	if e = d.publishTargets(); e != nil {
		return e
	}
	e = d.flushSaves()
	mark("saved")
	return e
}

func (d *Driver) AdmitTargets(ctx context.Context, targets []Target, clock ClockSample, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	if len(targets) < 1 || len(targets) > 200 {
		return ErrInvalid
	}
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return e
	}
	defer leave()
	restore := d.useFastSaves()
	defer restore()
	if _, e = d.observe(ctx, true); e != nil {
		return e
	}
	now, e := d.boot()
	if e != nil {
		return e
	}
	if _, e = remaining(clock, maxUnix, now, 0); e != nil {
		return e
	}
	state, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	var script []byte
	pending := make([]uint16, 0, len(targets))
	for _, t := range targets {
		n, r, err := d.exact(t)
		if err != nil {
			return err
		}
		deadline, err := t.Policy.EffectiveDeadline(t.FirstObservedUnix)
		if err != nil {
			return ErrInvalid
		}
		if deadline != 0 {
			if _, err = remaining(clock, deadline, now, 0); err != nil {
				return err
			}
		}
		current, exists := state.admitted[t.AddressIPv4.Addr()]
		if r.Admitted && exists && (deadline == 0 && current == -1 || deadline != 0 && current >= 0) {
			continue
		}
		ttl := int64(-1)
		if deadline != 0 {
			boot, err := d.boot()
			if err != nil {
				return err
			}
			ttl, err = remaining(clock, deadline, boot, 0)
			if err != nil {
				return err
			}
			ttl -= 2000
			if ttl <= 0 {
				return ErrExpired
			}
		}
		script = append(script, d.admissionInput(t.AddressIPv4.Addr(), exists, ttl)...)
		pending = append(pending, n)
	}
	if len(script) > 0 {
		if e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, input: script}, g); e != nil {
			return e
		}
		verify, err := d.nftRead(ctx)
		if err != nil {
			return err
		}
		for _, t := range targets {
			if _, ok := verify.admitted[t.AddressIPv4.Addr()]; !ok {
				return ErrVerify
			}
		}
	}
	for _, n := range pending {
		record := d.targets[n]
		record.Admitted = true
		if e = d.saveTarget(n, record); e != nil {
			return e
		}
		d.targets[n] = record
	}
	return d.flushSaves()
}

func (d *Driver) ensurePolicyLocked(ctx context.Context, t Target, g wgnative.MutationGuard, verify, addressClear, skipSpeed bool) (bool, error) {
	n, e := d.target(t)
	if e != nil {
		return false, e
	}
	if !d.marker.Ready {
		return false, ErrVerify
	}
	if verify {
		if _, e = d.observe(ctx, true); e != nil {
			return false, e
		}
	}
	old, exists := d.targets[n]
	needsSpeed := !exists || !old.Prepared
	if exists {
		if old.Removing {
			return false, ErrConflict
		}
		previous, e := decodeRecord(old)
		if e != nil {
			return false, e
		}
		a, b := previous.Policy.Spec(), t.Policy.Spec()
		needsSpeed = needsSpeed || speed(previous) != speed(t)
		if a.ResourceID != b.ResourceID || a.Generation != b.Generation || a.UserID != b.UserID || a.MeterEpoch != b.MeterEpoch || a.Lifetime != b.Lifetime {
			return false, ErrConflict
		}
		if b.Revision < a.Revision {
			return false, ErrConflict
		}
		if b.Revision == a.Revision && previous.Policy.Digest() != t.Policy.Digest() {
			return false, ErrConflict
		}
		if old.First != 0 && old.First != t.FirstObservedUnix {
			return false, ErrConflict
		}
		if sameTarget(old, t) && old.Prepared {
			return false, nil
		}
	}
	for other, r := range d.targets {
		if other == n {
			continue
		}
		known, e := decodeRecord(r)
		if e != nil {
			return false, e
		}
		if known.Policy.Spec().ResourceID == t.Policy.Spec().ResourceID {
			return false, ErrConflict
		}
	}
	if !exists && len(d.targets) >= maxPeers {
		return false, ErrConflict
	}
	if !addressClear {
		if e = d.blockAddress(ctx, t.AddressIPv4.Addr(), g); e != nil {
			return false, e
		}
	}
	record := targetRecord(t)
	if exists {
		copy := old
		copy.Previous = nil
		record.Previous = &copy
	}
	if e = d.saveTarget(n, record); e != nil {
		return false, e
	}
	d.targets[n] = record
	if e = d.publishTargets(); e != nil {
		return false, e
	}
	if needsSpeed && !skipSpeed {
		if e = d.prepareSpeed(ctx, t, n, g); e != nil {
			return false, e
		}
	}
	record.Prepared = true
	d.targets[n] = record
	if verify {
		if _, e = d.observe(ctx, true); e != nil {
			record.Prepared = false
			d.targets[n] = record
			return false, e
		}
	}
	record.Previous = nil
	d.targets[n] = record
	if e = d.publishTargets(); e != nil {
		return false, e
	}
	if e = d.saveTarget(n, record); e != nil {
		return false, e
	}
	return true, nil
}
func (d *Driver) exact(t Target) (uint16, persistedTarget, error) {
	n, e := d.target(t)
	if e != nil {
		return 0, persistedTarget{}, e
	}
	r, ok := d.targets[n]
	if !ok || !sameTarget(r, t) || !r.Prepared || r.firstPending {
		return 0, persistedTarget{}, ErrConflict
	}
	return n, r, nil
}
func (d *Driver) blockAddress(ctx context.Context, addr netip.Addr, g wgnative.MutationGuard) error {
	state, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if e = d.validateAdmissions(state); e != nil {
		return e
	}
	if _, present := state.admitted[addr]; !present {
		return nil
	}
	if e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, input: d.admissionInput(addr, true, 0)}, g); e != nil {
		return e
	}
	check, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if _, present := check.admitted[addr]; present {
		return ErrVerify
	}
	return nil
}
func (d *Driver) Block(ctx context.Context, t Target, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return e
	}
	defer leave()
	n, r, e := d.exact(t)
	if e != nil {
		return e
	}
	if e = d.blockAddress(ctx, t.AddressIPv4.Addr(), g); e != nil {
		return e
	}
	if !r.Admitted {
		return nil
	}
	r.Admitted = false
	if e = d.saveTarget(n, r); e != nil {
		return e
	}
	d.targets[n] = r
	return nil
}
func (d *Driver) Admit(ctx context.Context, t Target, clock ClockSample, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return e
	}
	defer leave()
	n, r, e := d.exact(t)
	if e != nil {
		return e
	}
	if _, e = d.observe(ctx, true); e != nil {
		return e
	}
	deadline, e := t.Policy.EffectiveDeadline(t.FirstObservedUnix)
	if e != nil {
		return ErrInvalid
	}
	now, e := d.boot()
	if e != nil {
		return e
	}
	if _, e = remaining(clock, maxUnix, now, 0); e != nil {
		return e
	}
	if deadline != 0 {
		if _, e = remaining(clock, deadline, now, 0); e != nil {
			return e
		}
	}
	state, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	current, exists := state.admitted[t.AddressIPv4.Addr()]
	if r.Admitted && exists && (deadline == 0 && current == -1 || deadline != 0 && current >= 0) {
		return nil
	}
	e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, prepare: func() ([]byte, error) {
		ttl := int64(-1)
		if deadline != 0 {
			boot, e := d.boot()
			if e != nil {
				return nil, e
			}
			ttl, e = remaining(clock, deadline, boot, 0)
			if e != nil {
				return nil, e
			}
			ttl -= 2000
			if ttl <= 0 {
				return nil, ErrExpired
			}
		}
		return d.admissionInput(t.AddressIPv4.Addr(), exists, ttl), nil
	}}, g)
	if e != nil {
		return e
	}
	verify, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if _, ok := verify.admitted[t.AddressIPv4.Addr()]; !ok {
		return ErrVerify
	}
	r.Admitted = true
	if e = d.saveTarget(n, r); e != nil {
		return e
	}
	d.targets[n] = r
	return nil
}
func (d *Driver) RenewWatchdog(ctx context.Context, clock ClockSample, ttl time.Duration, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	if d == nil || ctx == nil {
		return ErrInvalid
	}
	if g == nil {
		return ErrGuardDenied
	}
	if d.run == nil || d.identity == nil || d.boot == nil {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if !d.watchMu.TryLock() {
		return ErrBusy
	}
	defer d.watchMu.Unlock()
	if d.closedFlag.Load() {
		return ErrClosed
	}
	if !d.ready.Load() || ttl <= 0 || ttl > 5*time.Second {
		return ErrInvalid
	}
	state, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if e = d.checkPublishedAdmissions(state); e != nil {
		return e
	}
	e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, prepare: func() ([]byte, error) {
		boot, e := d.boot()
		if e != nil {
			return nil, e
		}
		if clock.CeilingUnixSeconds < 1 || clock.CeilingUnixSeconds > maxUnix || clock.BootTimeNanos < 0 || boot < clock.BootTimeNanos || boot-clock.BootTimeNanos > int64(5*time.Second) {
			return nil, ErrExpired
		}
		elapsed := (boot - clock.BootTimeNanos + int64(time.Millisecond) - 1) / int64(time.Millisecond)
		ms := int64(5000) - elapsed - 2000
		capMS := int64(ttl / time.Millisecond)
		if ms > capMS {
			ms = capMS
		}
		if ms <= 0 {
			return nil, ErrExpired
		}
		var b strings.Builder
		fmt.Fprintf(&b, "flush set inet %s watchdog\n", d.names.Table)
		for _, name := range []string{d.cfg.Native.Name, d.names.IFB} {
			fmt.Fprintf(&b, "add element inet %s watchdog { %q timeout %sms }\n", d.names.Table, name, strconv.FormatInt(ms, 10))
		}
		return []byte(b.String()), nil
	}}, g)
	if e != nil {
		return e
	}
	verify, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if verify.watch[d.cfg.Native.Name] <= 0 || verify.watch[d.names.IFB] <= 0 {
		return ErrExpired
	}
	return nil
}

func (d *Driver) BlockInterface(ctx context.Context, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	if d == nil || ctx == nil {
		return ErrInvalid
	}
	if g == nil {
		return ErrGuardDenied
	}
	if d.run == nil || d.identity == nil {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if !d.watchMu.TryLock() {
		return ErrBusy
	}
	defer d.watchMu.Unlock()
	if d.closedFlag.Load() {
		return ErrClosed
	}
	state, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if len(state.watch) == 0 {
		return nil
	}
	input := []byte("flush set inet " + d.names.Table + " watchdog\n")
	if e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, input: input}, g); e != nil {
		return e
	}
	verify, e := d.nftRead(ctx)
	if e != nil {
		return e
	}
	if len(verify.watch) != 0 {
		return ErrVerify
	}
	return nil
}
func (d *Driver) RemovePolicy(ctx context.Context, t Target, g wgnative.MutationGuard) (failure error) {
	defer d.checkAfter(&failure)
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return e
	}
	defer leave()
	n, e := d.target(t)
	if e != nil {
		return e
	}
	r, exists := d.targets[n]
	if !exists {

		if _, e = d.observe(ctx, true); e != nil {
			return e
		}
		return nil
	}
	if !sameRemovalTarget(r, t) || !r.Prepared && !r.Removing {
		return ErrConflict
	}
	if e = d.blockAddress(ctx, t.AddressIPv4.Addr(), g); e != nil {
		return e
	}
	unlimited := t.Policy.Spec()
	unlimited.SpeedKbps = nil
	p, e := wgpolicy.New(unlimited)
	if e != nil {
		return e
	}
	zero := t
	zero.Policy = p
	r.Prepared = false
	r.Removing = true
	old := r
	old.Previous = nil
	r.Previous = &old
	d.targets[n] = r
	if e = d.publishTargets(); e != nil {
		return e
	}
	if e = d.saveTarget(n, r); e != nil {
		return e
	}
	if e = d.prepareSpeed(ctx, zero, n, g); e != nil {
		return e
	}
	delete(d.targets, n)
	if _, e = d.observe(ctx, true); e != nil {
		d.targets[n] = r
		return e
	}
	if e = d.deleteTarget(n); e != nil {
		d.targets[n] = r
		return e
	}
	if e = d.publishTargets(); e != nil {
		return e
	}
	return nil
}

func sameRemovalTarget(r persistedTarget, t Target) bool {
	if sameTarget(r, t) {
		return true
	}
	previous, e := decodeRecord(r)
	if e != nil || r.First != 0 || t.FirstObservedUnix <= 0 || previous.Policy.Digest() != t.Policy.Digest() || previous.AddressIPv4 != t.AddressIPv4 || t.Policy.Spec().ExpiryMode != "first_connection" {
		return false
	}
	_, e = t.Policy.EffectiveDeadline(t.FirstObservedUnix)
	return e == nil
}
