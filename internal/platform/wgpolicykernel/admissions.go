package wgpolicykernel

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/netip"
	"sort"
	"time"

	"apadana.local/apadana/internal/platform/wgnative"
)

type AdmissionResult struct {
	Targets, Allowed, Changed int
	WatchdogLive              bool
}

type admissionTarget struct {
	minor    uint16
	target   Target
	record   persistedTarget
	request  bool
	deadline int64
}
type admissionDecision struct {
	allowed bool
	ttl     int64
	change  bool
}

var errAdmissionsUnchanged = errors.New("wireguard admissions unchanged before execution")

func (d *Driver) ReconcileAdmissions(ctx context.Context, targets []Target, allowed []bool, clock ClockSample, g wgnative.MutationGuard) (AdmissionResult, error) {
	waited := time.Now()
	leave, e := d.enter(ctx, g, true)
	if e != nil {
		return AdmissionResult{}, e
	}
	held := time.Now()
	defer func() {
		if time.Since(waited) > 500*time.Millisecond {
			log.Printf("wireguard kernel admissions peers=%d wait=%s held=%s", len(targets), held.Sub(waited).Round(time.Millisecond), time.Since(held).Round(time.Millisecond))
		}
	}()
	defer leave()
	if !d.marker.Ready || !d.ready.Load() {
		return AdmissionResult{}, ErrVerify
	}
	entries, e := d.admissionTargets(append([]Target(nil), targets...), append([]bool(nil), allowed...))
	if e != nil {
		return AdmissionResult{}, e
	}
	observation, state, e := d.admissionState(ctx)
	if e != nil {
		return AdmissionResult{}, e
	}
	boot, e := d.boot()
	if e != nil {
		return AdmissionResult{}, e
	}
	plan, changed, e := admissionDecisions(entries, state, clock, boot)
	if e != nil {
		return AdmissionResult{}, e
	}
	stray := strayAdmissions(entries, state)
	changed += len(stray)

	for i := range entries {
		entry := &entries[i]
		if entry.record.First == entry.target.FirstObservedUnix && !entry.record.firstPending {
			continue
		}
		if e = admissionGuard(ctx, g); e != nil {
			return AdmissionResult{}, e
		}
		entry.record.First = entry.target.FirstObservedUnix
		entry.record.firstPending = true
		d.targets[entry.minor] = entry.record
		if e = d.saveTarget(entry.minor, entry.record); e != nil {
			return AdmissionResult{}, e
		}
		entry.record.firstPending = false
		d.targets[entry.minor] = entry.record
	}
	if changed > 0 {
		e = d.effect(ctx, execRequest{tool: "nft", args: []string{"-f", "-"}, prepare: func() ([]byte, error) {
			boot, e := d.boot()
			if e != nil {
				return nil, e
			}
			plan, changed, e = admissionDecisions(entries, state, clock, boot)
			if e != nil {
				return nil, e
			}
			changed += len(stray)
			if changed == 0 {
				return nil, errAdmissionsUnchanged
			}
			var input bytes.Buffer
			for _, a := range stray {
				input.Write(d.admissionInput(a, true, 0))
			}
			for i, entry := range entries {
				if !plan[i].change {
					continue
				}
				_, exists := state.admitted[entry.target.AddressIPv4.Addr()]
				input.Write(d.admissionInput(entry.target.AddressIPv4.Addr(), exists, plan[i].ttl))
				if input.Len() > 64<<20 {
					return nil, ErrOutputLimit
				}
			}
			return input.Bytes(), nil
		}}, g)
		if e != nil && !errors.Is(e, errAdmissionsUnchanged) {
			return AdmissionResult{}, e
		}
		if changed > 0 {
			if state, e = d.nftRead(ctx); e != nil {
				return AdmissionResult{}, e
			}
			if e = d.validateAdmissions(state); e != nil {
				return AdmissionResult{}, e
			}
			observation.WatchdogLive = state.watch[d.cfg.Native.Name] > 0 && state.watch[d.names.IFB] > 0
			observation.AdmittedPeers = len(state.admitted)
		}
	}
	if e = admissionGuard(ctx, g); e != nil {
		return AdmissionResult{}, e
	}
	boot, e = d.boot()
	if e != nil {
		return AdmissionResult{}, e
	}
	if _, e = remaining(clock, maxUnix, boot, 0); e != nil {
		return AdmissionResult{}, e
	}
	if len(strayAdmissions(entries, state)) != 0 {
		return AdmissionResult{}, ErrVerify
	}
	result := AdmissionResult{Targets: len(entries), Changed: changed, WatchdogLive: observation.WatchdogLive}
	restore := d.useFastSaves()
	defer restore()
	saved := false
	listed := make(map[uint16]bool, len(entries))
	for _, entry := range entries {
		listed[entry.minor] = true
	}
	for minor, record := range d.targets {
		if listed[minor] || !record.Admitted {
			continue
		}
		if e = admissionGuard(ctx, g); e != nil {
			return AdmissionResult{}, e
		}
		record.Admitted = false
		if e = d.saveTarget(minor, record); e != nil {
			return AdmissionResult{}, e
		}
		saved = true
		d.targets[minor] = record
	}
	for i, entry := range entries {
		if e = verifyAdmission(entry, plan[i], state, clock, boot); e != nil {
			return AdmissionResult{}, e
		}
		if plan[i].allowed {
			result.Allowed++
		}
		if entry.record.Admitted != plan[i].allowed {
			if e = admissionGuard(ctx, g); e != nil {
				return AdmissionResult{}, e
			}
			entry.record.Admitted = plan[i].allowed
			if e = d.saveTarget(entry.minor, entry.record); e != nil {
				return AdmissionResult{}, e
			}
			saved = true
			d.targets[entry.minor] = entry.record
		}
	}
	if saved {
		if e = d.flushSaves(); e != nil {
			return AdmissionResult{}, e
		}
	}
	return result, nil
}

func strayAdmissions(entries []admissionTarget, state nftState) []netip.Addr {
	listed := make(map[netip.Addr]bool, len(entries))
	for _, entry := range entries {
		listed[entry.target.AddressIPv4.Addr()] = true
	}
	var out []netip.Addr
	for a := range state.admitted {
		if !listed[a] {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

func admissionGuard(ctx context.Context, g wgnative.MutationGuard) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if g == nil || g(ctx) != nil {
		return ErrGuardDenied
	}
	return ctx.Err()
}

func (d *Driver) admissionTargets(targets []Target, allowed []bool) ([]admissionTarget, error) {
	if len(targets) > maxPeers || len(targets) != len(allowed) {
		return nil, ErrConflict
	}
	out := make([]admissionTarget, 0, len(targets))
	seen, resources := map[uint16]bool{}, map[string]bool{}
	for i, target := range targets {
		n, e := d.target(target)
		if e != nil {
			return nil, e
		}
		if seen[n] {
			return nil, ErrConflict
		}
		r, ok := d.targets[n]
		spec := target.Policy.Spec()
		if !ok || !r.Prepared || r.Removing || r.Previous != nil || !bytes.Equal(r.Policy, target.Policy.Canonical()) || r.Address != target.AddressIPv4.String() || r.First != target.FirstObservedUnix && (r.First != 0 || target.FirstObservedUnix <= 0 || spec.ExpiryMode != "first_connection") {
			seen[n] = true
			continue
		}
		resource := spec.ResourceID
		if resources[resource] {
			return nil, ErrConflict
		}
		deadline, e := target.Policy.EffectiveDeadline(target.FirstObservedUnix)
		if e != nil {
			return nil, ErrInvalid
		}
		seen[n], resources[resource] = true, true
		out = append(out, admissionTarget{n, target, r, allowed[i], deadline})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].minor < out[j].minor })
	return out, nil
}

func admissionDecisions(entries []admissionTarget, state nftState, clock ClockSample, boot int64) ([]admissionDecision, int, error) {
	if _, e := remaining(clock, maxUnix, boot, 0); e != nil {
		return nil, 0, e
	}
	out := make([]admissionDecision, len(entries))
	changes := 0
	for i, entry := range entries {
		decision := admissionDecision{allowed: entry.request, ttl: -1}
		if entry.deadline != 0 {
			ttl, e := remaining(clock, entry.deadline, boot, 0)
			decision.allowed = decision.allowed && e == nil && ttl > 2000
			decision.ttl = ttl - 2000
		}
		current, exists := state.admitted[entry.target.AddressIPv4.Addr()]
		if !decision.allowed {
			decision.ttl = 0
			decision.change = exists
		} else {

			decision.change = !exists || decision.ttl == -1 && current != -1 || decision.ttl > 0 && (current < 0 || current > (decision.ttl+2000)/1000)
		}
		if decision.change {
			changes++
		}
		out[i] = decision
	}
	return out, changes, nil
}

func verifyAdmission(entry admissionTarget, decision admissionDecision, state nftState, clock ClockSample, boot int64) error {
	current, exists := state.admitted[entry.target.AddressIPv4.Addr()]
	if !decision.allowed {
		if exists {
			return ErrVerify
		}
		return nil
	}
	if !exists || entry.deadline == 0 && current != -1 || entry.deadline != 0 && current < 0 {
		return ErrVerify
	}
	if entry.deadline != 0 {
		left, e := remaining(clock, entry.deadline, boot, 0)
		if e != nil || current > left/1000 {
			return ErrExpired
		}
	}
	return nil
}
