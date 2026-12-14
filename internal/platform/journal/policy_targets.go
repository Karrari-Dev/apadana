package journal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

var ErrPolicyPending = errors.New("journal wireguard policy is pending")

type PolicyTarget struct {
	Binding           CounterBinding
	PublicKey         [32]byte
	AddressIPv4       netip.Prefix
	InterfaceIdentity [32]byte
	Policy            PolicyState
	ObservedTotal     ObservedTotal
	Period            accounting.Credit
}

func (PolicyTarget) String() string               { return "journal.PolicyTarget[metadata]" }
func (p PolicyTarget) GoString() string           { return p.String() }
func (p PolicyTarget) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, p.String()) }

const policyTargetsSQL = `SELECT
 p.resource_id,p.generation,p.state,p.interface_id,p.interface_identity,p.public_key,p.address_ipv4,p.credential_revision,p.psk_ref_id,p.psk_ref_version,
 w.command_id,w.resource_id,w.generation,w.command_revision,w.policy_revision,w.user_id,w.lifetime,w.canonical_policy,w.policy_digest,w.command_digest,w.interface_identity,
 h.command_id,h.generation,h.revision,h.operation,h.digest,
 i.resource_id,i.generation,i.revision,i.operation,i.digest,i.state,i.completed_at,
 pm.resource_id,pm.generation,cm.lifetime,hm.resource_id,hm.generation,
 c.lifetime,c.user_id,c.resource_id,c.generation,c.protocol,c.baseline_up,c.baseline_down,c.latest_sequence,c.latest_up,c.latest_down,c.latest_terminal,
 m.meter_epoch,m.first_observed,t.upload_bytes,t.download_bytes,
 bp.cutoff_upload,bp.cutoff_download,bp.late_upload,bp.late_download
 FROM peer_bindings p
 LEFT JOIN wireguard_policy_commands w ON w.resource_id=p.resource_id AND w.generation=p.generation
  AND w.command_revision=(SELECT MAX(n.command_revision) FROM wireguard_policy_commands n WHERE n.resource_id=p.resource_id AND n.generation=p.generation)
 LEFT JOIN resource_highwater h ON h.resource_id=p.resource_id
 LEFT JOIN inbox i ON i.command_id=h.command_id
 LEFT JOIN peer_command_bindings hm ON hm.command_id=h.command_id
 LEFT JOIN peer_command_bindings pm ON pm.command_id=w.command_id
 LEFT JOIN counter_command_bindings cm ON cm.command_id=w.command_id
 LEFT JOIN counter_spool c ON c.resource_id=p.resource_id AND c.generation=p.generation AND c.latest_terminal=0
 LEFT JOIN policy_user_meters m ON m.user_id=w.user_id
 LEFT JOIN observed_user_totals t ON t.user_id=w.user_id
 LEFT JOIN billing_periods bp ON bp.user_id=w.user_id AND bp.closed=0
 WHERE p.interface_id=? AND p.state IN ('active','reserved')
 ORDER BY p.resource_id,p.generation,c.lifetime LIMIT 65535`

func (s *Store) PolicyTargets(ctx context.Context, interfaceID string) (out []PolicyTarget, err error) {
	defer func() {
		if err != nil {
			out = nil
			if !errors.Is(err, ErrPolicyPending) {
				err = policyError(ctx, err)
			}
		}
	}()
	if s == nil || ctx == nil || !command.ValidID(interfaceID) {
		return nil, accounting.ErrInvalid
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err = s.counterReady(ctx); err != nil {
		return nil, err
	}
	queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(queryCtx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(queryCtx, policyTargetsSQL, interfaceID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out = make([]PolicyTarget, 0)
	seenResource := make(map[string]bool)
	seenKey := make(map[[32]byte]bool)
	seenAddress := make(map[netip.Prefix]bool)
	closed := make(map[string]bool)
	for rows.Next() {
		if len(out) >= wgepoch.MaxRecoveryPeers {
			return nil, ErrConflict
		}
		v, e := scanPolicyTarget(rows, s.nodeID, interfaceID)
		if errors.Is(e, ErrPolicyPending) || errors.Is(e, ErrPolicyMissing) || errors.Is(e, ErrCounterMissing) || errors.Is(e, ErrConflict) {
			closed[v.Binding.ResourceID] = true
			continue
		}
		if e != nil {
			return nil, e
		}
		if seenResource[v.Binding.ResourceID] || seenKey[v.PublicKey] || seenAddress[v.AddressIPv4] {
			return nil, ErrConflict
		}
		seenResource[v.Binding.ResourceID], seenKey[v.PublicKey], seenAddress[v.AddressIPv4] = true, true, true
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if e = rows.Close(); e != nil {
		return nil, e
	}
	if e = queryCtx.Err(); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	open := out[:0]
	for _, v := range out {
		if !closed[v.Binding.ResourceID] {
			open = append(open, v)
		}
	}
	return open, nil
}

func scanPolicyTarget(row interface{ Scan(...any) error }, node, interfaceID string) (result PolicyTarget, err error) {
	var out PolicyTarget
	var resource, peerState, iface, address string
	defer func() {
		if err != nil {
			result = PolicyTarget{Binding: CounterBinding{ResourceID: resource}}
		}
	}()
	var generation, credential int64
	var stamp, key, raw, policyDigest, commandDigest, policyStamp, highDigest, inboxDigest []byte
	var psk sql.NullString
	var pskVersion sql.NullInt64
	var pc, pr, pu, pl, hc, hop, ir, iop, istate, pmr, cml, hmr, cl, cu, cr, cp, meter sql.NullString
	var pg, pcr, ppr, hg, hr, ig, iv, completed, pmg, hmg, cg, baseUp, baseDown, sequence, latestUp, latestDown, terminal, first, totalUp, totalDown, cutUp, cutDown, lateUp, lateDown sql.NullInt64
	e := row.Scan(&resource, &generation, &peerState, &iface, &stamp, &key, &address, &credential, &psk, &pskVersion,
		&pc, &pr, &pg, &pcr, &ppr, &pu, &pl, &raw, &policyDigest, &commandDigest, &policyStamp,
		&hc, &hg, &hr, &hop, &highDigest,
		&ir, &ig, &iv, &iop, &inboxDigest, &istate, &completed,
		&pmr, &pmg, &cml, &hmr, &hmg,
		&cl, &cu, &cr, &cg, &cp, &baseUp, &baseDown, &sequence, &latestUp, &latestDown, &terminal,
		&meter, &first, &totalUp, &totalDown, &cutUp, &cutDown, &lateUp, &lateDown)
	if e != nil {
		return out, e
	}
	if !command.ValidID(resource) || generation < 1 || iface != interfaceID || credential < 1 || len(stamp) != 32 || len(key) != 32 || psk.Valid != pskVersion.Valid || psk.Valid && (!command.ValidID(psk.String) || pskVersion.Int64 < 1) {
		return out, ErrConflict
	}
	copy(out.InterfaceIdentity[:], stamp)
	copy(out.PublicKey[:], key)
	out.AddressIPv4, e = netip.ParsePrefix(address)
	if e != nil || !out.AddressIPv4.Addr().Is4() || out.AddressIPv4.Bits() != 32 || out.AddressIPv4.String() != address || out.PublicKey == ([32]byte{}) || out.InterfaceIdentity == ([32]byte{}) {
		return PolicyTarget{}, ErrConflict
	}
	var highSum [32]byte
	copy(highSum[:], highDigest)
	if !hc.Valid || !command.ValidID(hc.String) || !hg.Valid || hg.Int64 != generation || !hr.Valid || hr.Int64 < 1 || !hop.Valid || hop.String != "ensure" && hop.String != "remove" || len(highDigest) != 32 || highSum == ([32]byte{}) || !ir.Valid || ir.String != resource || !ig.Valid || ig.Int64 != generation || !iv.Valid || iv.Int64 != hr.Int64 || !iop.Valid || iop.String != hop.String || !bytes.Equal(inboxDigest, highDigest) || !istate.Valid || !hmr.Valid || hmr.String != resource || !hmg.Valid || hmg.Int64 != generation {
		return PolicyTarget{}, ErrConflict
	}
	if istate.String == "pending" && !completed.Valid {
		return PolicyTarget{}, ErrPolicyPending
	}
	if peerState != "active" {
		return PolicyTarget{}, ErrConflict
	}
	if !pc.Valid {
		return PolicyTarget{}, ErrPolicyMissing
	}
	p, e := wgpolicy.Decode(raw)
	if e != nil || !bytes.Equal(raw, p.Canonical()) || len(policyDigest) != 32 || len(commandDigest) != 32 || len(policyStamp) != 32 {
		return PolicyTarget{}, ErrConflict
	}
	var commandSum [32]byte
	copy(commandSum[:], commandDigest)
	if commandSum == ([32]byte{}) {
		return PolicyTarget{}, ErrConflict
	}
	spec, sum := p.Spec(), p.Digest()
	if !command.ValidID(pc.String) || !pr.Valid || pr.String != resource || !pg.Valid || pg.Int64 != generation || !pcr.Valid || pcr.Int64 < 1 || !ppr.Valid || ppr.Int64 != spec.Revision || !pu.Valid || pu.String != spec.UserID || !pl.Valid || pl.String != spec.Lifetime || spec.NodeID != node || spec.ResourceID != resource || spec.Generation != generation || !bytes.Equal(policyDigest, sum[:]) || !bytes.Equal(policyStamp, stamp) {
		return PolicyTarget{}, ErrConflict
	}
	if !hc.Valid || hc.String != pc.String || !hg.Valid || hg.Int64 != generation || !hr.Valid || hr.Int64 != pcr.Int64 || !hop.Valid || hop.String != "ensure" || !bytes.Equal(highDigest, commandDigest) || !ir.Valid || ir.String != resource || !ig.Valid || ig.Int64 != generation || !iv.Valid || iv.Int64 != pcr.Int64 || !iop.Valid || iop.String != "ensure" || !bytes.Equal(inboxDigest, commandDigest) || !istate.Valid || istate.String != "completed" || !completed.Valid || completed.Int64 <= 0 || !pmr.Valid || pmr.String != resource || !pmg.Valid || pmg.Int64 != generation || !cml.Valid || cml.String != spec.Lifetime {
		return PolicyTarget{}, ErrConflict
	}
	if !cl.Valid {
		return PolicyTarget{}, ErrCounterMissing
	}
	if !command.ValidID(cl.String) || cl.String != spec.Lifetime || !cu.Valid || cu.String != spec.UserID || !cr.Valid || cr.String != resource || !cg.Valid || cg.Int64 != generation || !cp.Valid || cp.String != "wireguard" || !baseUp.Valid || !baseDown.Valid || !sequence.Valid || !latestUp.Valid || !latestDown.Valid || !terminal.Valid || terminal.Int64 != 0 {
		return PolicyTarget{}, ErrConflict
	}
	base := accounting.Sample{Lifetime: cl.String, Sequence: 1, UploadBytes: baseUp.Int64, DownloadBytes: baseDown.Int64}
	latest := accounting.Sample{Lifetime: cl.String, Sequence: sequence.Int64, UploadBytes: latestUp.Int64, DownloadBytes: latestDown.Int64}
	if _, e := accounting.Advance(&base, latest); e != nil {
		return PolicyTarget{}, ErrConflict
	}
	if !meter.Valid || !command.ValidID(meter.String) || meter.String != spec.MeterEpoch || !first.Valid || first.Int64 < 0 || first.Int64 > policyMaxUnix || !totalUp.Valid || !totalDown.Valid || totalUp.Int64 < spec.KnownSpentUpload || totalDown.Int64 < spec.KnownSpentDownload || totalUp.Int64 < latestUp.Int64-baseUp.Int64 || totalDown.Int64 < latestDown.Int64-baseDown.Int64 {
		return PolicyTarget{}, ErrConflict
	}
	firstObserved := first.Int64
	if spec.ExpiryMode != "first_connection" {
		firstObserved = 0
	} else if spec.FirstObservedUnix != 0 && firstObserved != spec.FirstObservedUnix {
		return PolicyTarget{}, ErrConflict
	}
	deadline, e := p.EffectiveDeadline(firstObserved)
	if e != nil {
		return PolicyTarget{}, ErrConflict
	}
	out.Binding = CounterBinding{Lifetime: spec.Lifetime, NodeID: node, UserID: spec.UserID, ResourceID: resource, Generation: generation, Protocol: "wireguard"}
	out.Policy = PolicyState{Snapshot: p, CommandID: pc.String, InterfaceIdentity: out.InterfaceIdentity, FirstObservedUnix: firstObserved, EffectiveDeadlineUnix: deadline}
	copy(out.Policy.CommandDigest[:], commandDigest)
	out.ObservedTotal = ObservedTotal{NodeID: node, UserID: spec.UserID, MeterEpoch: meter.String, UploadBytes: totalUp.Int64, DownloadBytes: totalDown.Int64}
	excluded := accounting.Credit{}
	if cutUp.Valid || cutDown.Valid || lateUp.Valid || lateDown.Valid {
		if !cutUp.Valid || !cutDown.Valid || !lateUp.Valid || !lateDown.Valid || cutUp.Int64 > math.MaxInt64-lateUp.Int64 || cutDown.Int64 > math.MaxInt64-lateDown.Int64 {
			return PolicyTarget{}, ErrConflict
		}
		excluded = accounting.Credit{UploadBytes: cutUp.Int64 + lateUp.Int64, DownloadBytes: cutDown.Int64 + lateDown.Int64}
	}
	out.Period, e = accounting.PeriodUsage(accounting.Credit{UploadBytes: totalUp.Int64, DownloadBytes: totalDown.Int64}, excluded)
	if e != nil {
		return PolicyTarget{}, ErrConflict
	}
	return out, nil
}
