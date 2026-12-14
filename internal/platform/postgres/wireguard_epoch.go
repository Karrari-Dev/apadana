package postgres

import (
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"io"
	"math"
	"sort"
)

var ErrWGEpochDrain = errors.New("wireguard native epoch evidence awaits durable accounting")

type WGNativeEpochRecoveryFence struct{ AccountRevision, Generation, CommandRevision, PolicyRevision, ContinuityVersion int64 }
type WGNativeEpochRecoveryPlan struct {
	EventDigest                  [32]byte
	ContinuityVersion            int64
	Outcome                      string
	UserID                       string
	AccountID                    int64
	Fence                        WGNativeEpochRecoveryFence
	Placement                    WGPlacement
	PSKEnvelope, PrivateEnvelope secretbox.Envelope
}
type WGNativeEpochRecoveryResult struct {
	EventDigest       [32]byte
	ContinuityVersion int64
	Outcome           string
	Placement         WGPlacement
}

func (WGNativeEpochRecoveryPlan) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[REDACTED WGNativeEpochRecoveryPlan]")
}
func (WGNativeEpochRecoveryResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[REDACTED WGNativeEpochRecoveryResult]")
}
func (WGNativeEpochRecoveryPlan) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED WGNativeEpochRecoveryPlan]"`), nil
}
func (WGNativeEpochRecoveryResult) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED WGNativeEpochRecoveryResult]"`), nil
}

func (s *WireGuardStore) nativeEpochLost(ctx context.Context, tx pgx.Tx, node, resource string, generation int64) error {
	var lost bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_native_epoch_losses WHERE node_id=$1 AND resource_id=$2 AND generation=$3)`, node, resource, generation).Scan(&lost); e != nil {
		return wgError(ctx, e)
	}
	if lost {
		return ErrWGConflict
	}
	return nil
}

func (s *WireGuardStore) RecordNativeEpochLossBatchTx(ctx context.Context, tx pgx.Tx, node string, facts []wgepoch.EpochLoss) ([][32]byte, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return nil, e
	}
	if !validID(node) || len(facts) < 1 || len(facts) > wgepoch.MaxLossBatch {
		return nil, ErrWGInvalid
	}
	type item struct {
		fact   wgepoch.EpochLoss
		raw    []byte
		digest [32]byte
		user   string
		index  int
	}
	items := make([]item, len(facts))
	out := make([][32]byte, len(facts))
	seen := map[string]bool{}
	for i, f := range facts {
		raw, d, e := wgepoch.CanonicalLoss(f)
		if e != nil || f.OldEpoch.NodeID != node || seen[f.Resource.ResourceID] {
			return nil, ErrWGInvalid
		}
		seen[f.Resource.ResourceID] = true
		owned, decodeErr := wgepoch.DecodeLoss(raw)
		if decodeErr != nil {
			return nil, ErrWGInvalid
		}
		items[i] = item{fact: owned, raw: raw, digest: d, index: i}
		out[i] = d
	}

	for i := range items {
		e := tx.QueryRow(ctx, `SELECT user_resource_id::text FROM user_wireguard_bindings WHERE node_id=$1 AND peer_resource_id=$2`, node, items[i].fact.Resource.ResourceID).Scan(&items[i].user)
		if e != nil {
			return nil, wgError(ctx, e)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].user == items[j].user {
			return items[i].fact.Resource.ResourceID < items[j].fact.Resource.ResourceID
		}
		return items[i].user < items[j].user
	})
	for _, it := range items {
		var id int64
		if e := tx.QueryRow(ctx, `SELECT id FROM user_accounts WHERE resource_id=$1 FOR UPDATE`, it.user).Scan(&id); e != nil {
			return nil, wgError(ctx, e)
		}
	}
	for _, it := range items {
		var prior []byte
		e := tx.QueryRow(ctx, `SELECT canonical FROM wireguard_native_epoch_losses WHERE digest=$1`, it.digest[:]).Scan(&prior)
		if e == nil {
			if !bytes.Equal(prior, it.raw) {
				return nil, ErrWGConflict
			}
			continue
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return nil, wgError(ctx, e)
		}
		f := it.fact
		r := f.Resource
		v, e := lockedWGPlacement(ctx, tx, node, r.ResourceID)
		if e != nil {
			return nil, e
		}
		if e = s.verifyEpochLossHistory(ctx, tx, f, it.user); e != nil {
			return nil, e
		}
		var active, selected, current bool
		e = tx.QueryRow(ctx, `SELECT u.active AND NOT u.deleted AND COALESCE((u.policy->>'wireguard_enabled')::boolean,false),
 EXISTS(SELECT 1 FROM user_assignments a JOIN user_locations l ON l.node_id=a.node_id AND l.id=1 AND l.is_main WHERE a.resource_id=u.resource_id AND a.node_id=$2 AND a.desired),
 EXISTS(SELECT 1 FROM user_wireguard_bindings b WHERE b.user_resource_id=u.resource_id AND b.node_id=$2 AND b.peer_resource_id=$3 AND b.is_current)
 FROM user_accounts u WHERE u.resource_id=$1`, it.user, node, r.ResourceID).Scan(&active, &selected, &current)
		if e != nil {
			return nil, wgError(ctx, e)
		}
		outcome := "recoverable"
		if v.Generation != r.Generation {
			outcome = "historical"
		} else if !active || !selected || !current || v.Command.Operation != "ensure" || v.State != "active" && v.State != "pending" {
			outcome = "closed_after_epoch_loss"
		} else if f.ContinuityBlockReason(wgepoch.KnownContinuityVersion) != "" || !v.Policy.Valid() {
			outcome = "blocked_gap"
		}
		_, e = tx.Exec(ctx, `INSERT INTO wireguard_native_epoch_losses(digest,recovery_id,node_id,interface_id,old_epoch_id,old_boot_id,current_boot_id,resource_id,generation,user_id,command_id,canonical,outcome) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, it.digest[:], f.RecoveryID, node, f.OldEpoch.InterfaceID, f.OldEpoch.EpochID, f.OldEpoch.BootID, f.CurrentBootID, r.ResourceID, r.Generation, it.user, r.Command.ID, it.raw, outcome)
		if e != nil {
			return nil, wgError(ctx, e)
		}
		var epoch any
		if r.MeterEpoch != "" {
			epoch = r.MeterEpoch
		}
		_, e = tx.Exec(ctx, `INSERT INTO wireguard_accounting_gaps(loss_digest,user_id,meter_epoch,known_upload_bytes,known_download_bytes,first_use_uncertain,status) VALUES($1,$2,$3,$4,$5,$6,'unresolved')`, it.digest[:], it.user, epoch, r.KnownUploadBytes, r.KnownDownloadBytes, r.FirstObservedUnix == 0)
		if e != nil {
			return nil, wgError(ctx, e)
		}

		_, e = tx.Exec(ctx, `UPDATE sync_commands SET state='superseded',lease_token=NULL,lease_until=NULL,error_code='native_epoch_lost',finished_at=clock_timestamp() WHERE node_id=$1 AND resource_id=$2 AND generation=$3 AND state IN('queued','leased')`, node, r.ResourceID, r.Generation)
		if e != nil {
			return nil, wgError(ctx, e)
		}
		if outcome == "closed_after_epoch_loss" {
			if _, e = s.RepairNativeEpochClosureTx(ctx, tx, node, it.digest); e != nil {
				return nil, e
			}
		}
	}
	return out, ctx.Err()
}

func (s *WireGuardStore) verifyEpochLossHistory(ctx context.Context, tx pgx.Tx, f wgepoch.EpochLoss, user string) error {
	r := f.Resource
	node := f.OldEpoch.NodeID
	proof, e := readWGCommandProof(ctx, tx, r.Command.ID)
	if e != nil {
		return e
	}
	d := proof.decoded
	if d.Envelope.NodeID != node || d.Envelope.ResourceID != r.ResourceID || d.Envelope.Generation != r.Generation || d.Envelope.Revision != r.Command.Revision || d.Envelope.Operation != r.Command.Operation || d.Digest != r.Command.Digest || d.Peer.InterfaceID != f.OldEpoch.InterfaceID || d.Peer.PublicKey != r.PublicKey || d.Peer.AddressIPv4.String() != r.AddressIPv4 || d.Peer.CredentialRevision != r.CredentialRevision {
		return ErrWGConflict
	}
	if d.Envelope.Operation == "ensure" && (d.Peer.PresharedKeyRef == nil || d.Peer.PresharedKeyRef.ID != r.PSKRefID || d.Peer.PresharedKeyRef.Version != r.PSKRefVersion) {
		return ErrWGConflict
	}
	op, e := s.loadWGOperation(ctx, tx, r.Command.ID)
	if e != nil || op.proofID != r.Command.ID {
		if e != nil {
			return e
		}
		return ErrWGConflict
	}
	origin, e := s.wgGenerationEnsure(ctx, tx, node, r.ResourceID, r.Generation)
	if e != nil {
		return e
	}
	if r.Counter == nil {
		return nil
	}
	c := r.Counter
	if c.UserID != user || c.Baseline.Lifetime != origin.proofID {
		return ErrWGConflict
	}
	var baseline, current accounting.Sample
	baseline.Lifetime = origin.proofID
	current.Lifetime = origin.proofID
	e = tx.QueryRow(ctx, `SELECT baseline_sequence,baseline_upload_bytes,baseline_download_bytes,baseline_terminal,sequence,upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1 AND node_id=$2 AND user_id=$3 AND protocol='wireguard'`, origin.proofID, node, user).Scan(&baseline.Sequence, &baseline.UploadBytes, &baseline.DownloadBytes, &baseline.Terminal, &current.Sequence, &current.UploadBytes, &current.DownloadBytes, &current.Terminal)
	if e != nil {
		return wgError(ctx, e)
	}
	if baseline != c.Baseline {
		return ErrWGConflict
	}
	advanced, e := accounting.Advance(&c.Latest, current)
	if e != nil || advanced.Stale {
		return ErrWGEpochDrain
	}
	up, down, e := wgPolicySpent(ctx, tx, user)
	if e != nil {
		return e
	}
	if up < r.KnownUploadBytes || down < r.KnownDownloadBytes {
		return ErrWGEpochDrain
	}
	if r.Policy != nil {
		p, e := readWGCommandProof(ctx, tx, r.Policy.CommandID)
		if e != nil {
			return e
		}
		if p.decoded.Digest != r.Policy.CommandDigest || p.decoded.Envelope.Revision != r.Policy.CommandRevision || !bytes.Equal(p.decoded.Policy.Canonical(), r.Policy.CanonicalPolicy) {
			return ErrWGConflict
		}
		if e = s.verifyWGPolicyCommand(ctx, tx, p.decoded); e != nil {
			return e
		}
		spec := p.decoded.Policy.Spec()
		if spec.UserID != user || spec.Lifetime != origin.proofID {
			return ErrWGConflict
		}
		var epoch string
		var first int64
		if e = tx.QueryRow(ctx, `SELECT meter_epoch::text,first_observed_unix FROM wireguard_user_meters WHERE user_id=$1`, user).Scan(&epoch, &first); e != nil {
			return wgError(ctx, e)
		}
		if epoch != r.MeterEpoch || r.FirstObservedUnix > 0 && first != r.FirstObservedUnix {
			return ErrWGEpochDrain
		}
		if r.FirstUse != nil {
			if e = s.verifyFirstUseEvidenceTx(ctx, tx, *r.FirstUse); e != nil {
				return e
			}
		}
	}
	return nil
}

func (s *WireGuardStore) readEpochLoss(ctx context.Context, tx pgx.Tx, node string, digest [32]byte) (wgepoch.EpochLoss, string, string, error) {
	var raw []byte
	var user, outcome string
	e := tx.QueryRow(ctx, `SELECT canonical,user_id::text,outcome FROM wireguard_native_epoch_losses WHERE digest=$1 AND node_id=$2`, digest[:], node).Scan(&raw, &user, &outcome)
	if e != nil {
		return wgepoch.EpochLoss{}, "", "", wgError(ctx, e)
	}
	f, e := wgepoch.DecodeLoss(raw)
	if e != nil {
		return wgepoch.EpochLoss{}, "", "", ErrWGStorage
	}
	_, sum, e := wgepoch.CanonicalLoss(f)
	if e != nil || sum != digest || f.OldEpoch.NodeID != node {
		return wgepoch.EpochLoss{}, "", "", ErrWGStorage
	}
	return f, user, outcome, nil
}

func (s *WireGuardStore) NativeEpochRecoveryPlanTx(ctx context.Context, tx pgx.Tx, node string, digest [32]byte) (WGNativeEpochRecoveryPlan, error) {
	return s.nativeEpochRecoveryPlanTx(ctx, tx, node, digest, "")
}
func (s *WireGuardStore) nativeEpochRecoveryPlanTx(ctx context.Context, tx pgx.Tx, node string, digest [32]byte, closeID string) (WGNativeEpochRecoveryPlan, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGNativeEpochRecoveryPlan{}, e
	}
	if !validID(node) || digest == ([32]byte{}) {
		return WGNativeEpochRecoveryPlan{}, ErrWGInvalid
	}
	f, user, outcome, e := s.readEpochLoss(ctx, tx, node, digest)
	if e != nil {
		return WGNativeEpochRecoveryPlan{}, e
	}
	out := WGNativeEpochRecoveryPlan{EventDigest: digest, Outcome: outcome, UserID: user, ContinuityVersion: wgepoch.KnownContinuityVersion, Fence: WGNativeEpochRecoveryFence{ContinuityVersion: wgepoch.KnownContinuityVersion}}

	if e = tx.QueryRow(ctx, `SELECT id,revision FROM user_accounts WHERE resource_id=$1 FOR UPDATE`, user).Scan(&out.AccountID, &out.Fence.AccountRevision); e != nil {
		return out, wgError(ctx, e)
	}
	v, e := lockedWGPlacement(ctx, tx, node, f.Resource.ResourceID)
	if e != nil {
		return out, e
	}
	out.Placement = v.WGPlacement
	var accepted string
	e = tx.QueryRow(ctx, `SELECT command_id::text FROM wireguard_native_epoch_recoveries WHERE loss_digest=$1`, digest[:]).Scan(&accepted)
	if e == nil {
		op, e := s.loadWGOperation(ctx, tx, accepted)
		if e != nil {
			return out, e
		}
		if op.input.EpochLossDigest == nil || *op.input.EpochLossDigest != digest {
			return out, ErrWGStorage
		}

		original := op.input.Intent
		if original == nil {
			return out, ErrWGStorage
		}
		out.Placement.Generation = original.Generation
		out.Placement.Revision = 1
		out.Placement.CredentialRevision = original.CredentialRevision
		out.Placement.PublicKey = original.PublicKey
		out.Placement.PSKRef = wireguard.SecretRef{ID: original.PSKBinding.SecretID, Version: original.PSKBinding.Version}
		out.Placement.PrivateRef = wireguard.SecretRef{ID: original.PrivateBinding.SecretID, Version: original.PrivateBinding.Version}
		out.Placement.Command = op.proof.Envelope
		out.Placement.Policy = op.proof.Policy
		out.Placement.State = "historical"
		out.Fence.Generation = op.input.ExpectedGeneration
		out.Fence.CommandRevision = op.input.ExpectedRevision
		if op.input.Policy != nil {
			out.Fence.PolicyRevision = op.input.Policy.Revision - 1
		}
		out.ContinuityVersion = op.input.ContinuityVersion
		out.Fence.ContinuityVersion = op.input.ContinuityVersion
		out.Outcome = "replay"
		return out, nil
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return out, wgError(ctx, e)
	}
	out.Fence.Generation = v.Generation
	out.Fence.CommandRevision = v.Revision
	if v.Policy.Valid() {
		out.Fence.PolicyRevision = v.Policy.Spec().Revision
	}
	if closeID != "" {
		close, e := readEpochClose(ctx, tx, closeID)
		if e != nil {
			return out, wgError(ctx, e)
		}
		if close.input.Retire || close.loss != digest || close.input.NodeID != node || close.input.ResourceID != v.ResourceID || close.input.ExpectedGeneration != v.Generation || close.input.ExpectedRevision != v.Revision || v.State != "epoch_disabled" {
			return out, ErrWGConflict
		}
		if e = s.verifyEpochClose(ctx, tx, close); e != nil {
			return out, e
		}
		if f.ContinuityBlockReason(wgepoch.KnownContinuityVersion) != "" {
			out.Outcome = "blocked_gap"
			return out, nil
		}
		outcome = "recoverable"
		out.Outcome = outcome
	}
	if outcome == "blocked_gap" && f.ContinuityBlockReason(wgepoch.KnownContinuityVersion) == "" {
		outcome = "recoverable"
		out.Outcome = outcome
	}
	if outcome != "recoverable" {
		return out, nil
	}
	var desired bool
	e = tx.QueryRow(ctx, `SELECT u.active AND NOT u.deleted AND COALESCE((u.policy->>'wireguard_enabled')::boolean,false)
 AND EXISTS(SELECT 1 FROM user_assignments a JOIN user_locations l ON l.node_id=a.node_id AND l.id=1 AND l.is_main WHERE a.resource_id=u.resource_id AND a.node_id=$2 AND a.desired)
 AND EXISTS(SELECT 1 FROM user_wireguard_bindings b WHERE b.user_resource_id=u.resource_id AND b.node_id=$2 AND b.peer_resource_id=$3 AND b.is_current)
 FROM user_accounts u WHERE u.resource_id=$1`, user, node, v.ResourceID).Scan(&desired)
	if e != nil {
		return out, wgError(ctx, e)
	}
	if !desired || closeID == "" && v.Command.Operation != "ensure" || v.State != "active" && v.State != "pending" && !(closeID != "" && v.State == "epoch_disabled") {
		out.Outcome = "closed_after_epoch_loss"
		return out, nil
	}
	if v.Generation != f.Resource.Generation {
		out.Outcome = "historical"
		return out, nil
	}
	if !v.Policy.Valid() {
		out.Outcome = "blocked_gap"
		return out, nil
	}
	if f.ContinuityBlockReason(wgepoch.KnownContinuityVersion) != "" {
		out.Outcome = "blocked_gap"
		return out, nil
	}
	if e = s.verifyEpochLossHistory(ctx, tx, f, user); e != nil {
		return out, e
	}
	origin, e := s.wgGenerationEnsure(ctx, tx, node, v.ResourceID, v.Generation)
	if e != nil {
		return out, e
	}
	if origin.input.Intent == nil {
		return out, ErrWGStorage
	}
	out.PSKEnvelope = origin.input.Intent.PSKEnvelope
	out.PrivateEnvelope = origin.input.Intent.PrivateEnvelope
	return out, nil
}

func (s *WireGuardStore) RecoverNativeEpochTx(ctx context.Context, tx pgx.Tx, node string, digest [32]byte, expected WGNativeEpochRecoveryFence, intent WGProvision, policy wgpolicy.Snapshot) (WGNativeEpochRecoveryResult, error) {
	return s.recoverNativeEpochTx(ctx, tx, node, digest, expected, intent, policy, "")
}
func (s *WireGuardStore) recoverNativeEpochTx(ctx context.Context, tx pgx.Tx, node string, digest [32]byte, expected WGNativeEpochRecoveryFence, intent WGProvision, policy wgpolicy.Snapshot, closeID string) (WGNativeEpochRecoveryResult, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGNativeEpochRecoveryResult{}, e
	}
	if !validID(node) || digest == ([32]byte{}) || !validWGIntent(intent) || intent.NodeID != node || !policy.Valid() || expected.AccountRevision < 1 || expected.Generation < 1 || expected.CommandRevision < 1 || expected.PolicyRevision < 1 || expected.ContinuityVersion < 0 || expected.ContinuityVersion > wgepoch.KnownContinuityVersion {
		return WGNativeEpochRecoveryResult{}, ErrWGInvalid
	}
	plan, e := s.nativeEpochRecoveryPlanTx(ctx, tx, node, digest, closeID)
	if e != nil {
		return WGNativeEpochRecoveryResult{}, e
	}
	out := WGNativeEpochRecoveryResult{EventDigest: digest, Outcome: plan.Outcome, Placement: plan.Placement, ContinuityVersion: plan.ContinuityVersion}
	if plan.Outcome == "replay" {
		if closeID != "" {
			spec := policy.Spec()
			in := wgOperationInput{Kind: "recover_epoch", OperationID: intent.CommandID, NodeID: node, ResourceID: intent.ResourceID, ExpectedGeneration: expected.Generation, ExpectedRevision: expected.CommandRevision, Intent: &intent, Policy: &spec, EpochLossDigest: &digest, EpochCloseOperationID: &closeID, ContinuityVersion: expected.ContinuityVersion}
			if intent.CommandID != plan.Placement.Command.ID {
				return out, ErrWGConflict
			}
			replay, e := s.replayWGOperation(ctx, tx, in)
			if e != nil {
				return out, e
			}
			if !replay {
				return out, ErrWGConflict
			}
		}
		return out, nil
	}
	if plan.Outcome != "recoverable" {
		return out, nil
	}
	if plan.Fence != expected || expected.ContinuityVersion != wgepoch.KnownContinuityVersion {
		return out, ErrWGConflict
	}
	v := plan.Placement
	if v.Generation == math.MaxInt64 || v.PSKRef.Version == math.MaxInt64 || v.PrivateRef.Version == math.MaxInt64 {
		return out, ErrWGInvalid
	}
	if intent.ResourceID != v.ResourceID || intent.InterfaceID != v.InterfaceID || intent.Generation != v.Generation+1 || intent.CredentialRevision != v.CredentialRevision || intent.PublicKey != v.PublicKey || intent.PSKBinding.SecretID != v.PSKRef.ID || intent.PSKBinding.Version != v.PSKRef.Version+1 || intent.PrivateBinding.SecretID != v.PrivateRef.ID || intent.PrivateBinding.Version != v.PrivateRef.Version+1 {
		return out, ErrWGConflict
	}
	row := wgPlacementRow{WGPlacement: v}
	if e = s.validateWGTransitionPolicy(ctx, tx, row, policy, intent); e != nil {
		return out, e
	}

	in := wgOperationInput{Kind: "recover_epoch", OperationID: intent.CommandID, NodeID: node, ResourceID: v.ResourceID, ExpectedGeneration: v.Generation, ExpectedRevision: v.Revision, Intent: &intent, EpochLossDigest: &digest, ContinuityVersion: wgepoch.KnownContinuityVersion}
	ps := policy.Spec()
	in.Policy = &ps
	var closeValue any
	if closeID != "" {
		in.EpochCloseOperationID = &closeID
		closeValue = closeID
	}
	raw, _, e := encodeWGOperation(in)
	clear(raw)
	if e != nil {
		return out, e
	}
	material := []struct {
		b secretbox.Binding
		e secretbox.Envelope
	}{{intent.PSKBinding, intent.PSKEnvelope}, {intent.PrivateBinding, intent.PrivateEnvelope}}
	if material[1].b.SecretID < material[0].b.SecretID {
		material[0], material[1] = material[1], material[0]
	}
	for _, m := range material {
		if e = s.secrets.PutTx(ctx, tx, m.b, m.e); e != nil {
			return out, wgError(ctx, e)
		}
	}
	p := v
	p.Generation = intent.Generation
	p.Revision = 1
	p.State = "pending"
	p.PSKRef.Version = intent.PSKBinding.Version
	p.PrivateRef.Version = intent.PrivateBinding.Version
	p.Policy = policy
	p.Command, e = wgCommand(p, intent.CommandID, "ensure")
	if e != nil {
		return out, e
	}
	created, e := PublishTx(ctx, tx, p.Command)
	if e != nil {
		return out, wgError(ctx, e)
	}
	if !created {
		return out, ErrWGConflict
	}
	_, e = tx.Exec(ctx, `INSERT INTO wireguard_native_epoch_recoveries(loss_digest,command_id,node_id,resource_id,old_generation,old_revision,new_generation,account_revision,close_operation_id,continuity_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, digest[:], intent.CommandID, node, p.ResourceID, v.Generation, v.Revision, p.Generation, expected.AccountRevision, closeValue, wgepoch.KnownContinuityVersion)
	if e != nil {
		return out, wgError(ctx, e)
	}
	_, e = NewAccountingStore(s.pool).RegisterLifetimeBatchTx(ctx, tx, []CounterRegistration{{Binding: CounterBinding{Lifetime: intent.CommandID, NodeID: node, UserID: plan.UserID, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: intent.CommandID, Sequence: 1}}})
	if e != nil {
		return out, wgError(ctx, e)
	}
	_, e = tx.Exec(ctx, `UPDATE wireguard_placements SET generation=$3,revision=1,state='pending',psk_version=$4,private_version=$5,command_id=$6 WHERE node_id=$1 AND resource_id=$2`, node, p.ResourceID, p.Generation, p.PSKRef.Version, p.PrivateRef.Version, intent.CommandID)
	if e != nil {
		return out, wgError(ctx, e)
	}
	if e = s.recordWGOperation(ctx, tx, in, intent.CommandID, policy); e != nil {
		return out, e
	}
	out.Outcome = "queued"
	out.Placement = p
	return out, nil
}

func (s *WireGuardStore) verifyWGEpochRecoveryProof(ctx context.Context, tx pgx.Tx, in wgOperationInput, d wireguard.DecodedCommand) error {
	if in.EpochLossDigest == nil || in.Intent == nil || in.Policy == nil {
		return ErrWGStorage
	}
	f, user, outcome, e := s.readEpochLoss(ctx, tx, in.NodeID, *in.EpochLossDigest)
	if e != nil {
		return e
	}
	var id string
	var oldGen, oldRev, newGen, continuityVersion int64
	var closeID *string
	e = tx.QueryRow(ctx, `SELECT command_id::text,old_generation,old_revision,new_generation,close_operation_id::text,continuity_version FROM wireguard_native_epoch_recoveries WHERE loss_digest=$1 AND node_id=$2 AND resource_id=$3`, in.EpochLossDigest[:], in.NodeID, in.ResourceID).Scan(&id, &oldGen, &oldRev, &newGen, &closeID, &continuityVersion)
	if e != nil {
		return wgError(ctx, e)
	}
	if continuityVersion != in.ContinuityVersion || continuityVersion < 0 || continuityVersion > wgepoch.KnownContinuityVersion {
		return ErrWGStorage
	}
	if continuityVersion == wgepoch.KnownContinuityVersion && outcome == "blocked_gap" && f.ContinuityBlockReason(continuityVersion) == "" {
		outcome = "recoverable"
	}
	if (closeID == nil) != (in.EpochCloseOperationID == nil) || closeID != nil && *closeID != *in.EpochCloseOperationID {
		return ErrWGStorage
	}
	if closeID != nil {
		close, er := readEpochClose(ctx, tx, *closeID)
		if er != nil || close.input.Retire || close.loss != *in.EpochLossDigest || close.input.ExpectedGeneration != oldGen || close.input.ExpectedRevision != oldRev {
			return ErrWGStorage
		}
		if er = s.verifyEpochClose(ctx, tx, close); er != nil {
			return er
		}
		outcome = "recoverable"
	}
	p, e := wgpolicy.New(*in.Policy)
	if e != nil || outcome != "recoverable" || id != in.OperationID || oldGen != in.ExpectedGeneration || oldRev != in.ExpectedRevision || newGen != in.Intent.Generation || f.Resource.Generation != oldGen || d.Peer.PublicKey != f.Resource.PublicKey || d.Peer.AddressIPv4.String() != f.Resource.AddressIPv4 || d.Policy.Digest() != p.Digest() || p.Spec().UserID != user || p.Spec().Lifetime != id {
		return ErrWGStorage
	}
	return nil
}

func (s *WireGuardStore) PendingNativeEpochRecoveriesTx(ctx context.Context, tx pgx.Tx, node string, limit int) ([][32]byte, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return nil, e
	}
	if !validID(node) || limit < 1 || limit > wgepoch.MaxLossBatch {
		return nil, ErrWGInvalid
	}
	rows, e := tx.Query(ctx, `WITH open AS MATERIALIZED (
 SELECT l.digest,l.node_id,l.resource_id,l.generation,l.user_id,l.canonical,l.recorded_at FROM wireguard_native_epoch_losses l
 WHERE l.node_id=$1 AND l.outcome IN('recoverable','blocked_gap')
 AND NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_recoveries r WHERE r.loss_digest=l.digest))
SELECT l.digest FROM open l
 CROSS JOIN LATERAL (SELECT convert_from(l.canonical,'UTF8')::jsonb->'resource' AS r) j
 JOIN user_accounts u ON u.resource_id=l.user_id
 JOIN wireguard_placements p ON p.node_id=l.node_id AND p.resource_id=l.resource_id AND p.generation=l.generation
 JOIN sync_commands c ON c.id=p.command_id AND c.operation='ensure'
 WHERE j.r->'policy' IS NOT NULL AND j.r->'policy'<>'null'::jsonb AND j.r->'counter' IS NOT NULL AND j.r->'counter'<>'null'::jsonb AND u.active AND NOT u.deleted
 AND COALESCE((u.policy->>'wireguard_enabled')::boolean,false) AND p.state IN('active','pending')
 AND EXISTS(SELECT 1 FROM user_assignments a JOIN user_locations n ON n.node_id=a.node_id AND n.id=1 AND n.is_main WHERE a.resource_id=u.resource_id AND a.node_id=l.node_id AND a.desired)
 ORDER BY l.recorded_at,l.digest LIMIT $2`, node, limit)
	if e != nil {
		return nil, wgError(ctx, e)
	}
	defer rows.Close()
	out := [][32]byte{}
	for rows.Next() {
		var raw []byte
		if e = rows.Scan(&raw); e != nil {
			return nil, wgError(ctx, e)
		}
		if len(raw) != 32 {
			return nil, ErrWGStorage
		}
		var d [32]byte
		copy(d[:], raw)
		out = append(out, d)
	}
	return out, wgError(ctx, rows.Err())
}

func (s *WireGuardStore) NativeEpochLossStateTx(ctx context.Context, tx pgx.Tx, node, resource string, generation int64) (string, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return "", e
	}
	if !validID(node) || !validID(resource) || generation < 1 {
		return "", ErrWGInvalid
	}
	var outcome string
	e := tx.QueryRow(ctx, `SELECT outcome FROM wireguard_native_epoch_losses WHERE node_id=$1 AND resource_id=$2 AND generation=$3 ORDER BY recorded_at LIMIT 1`, node, resource, generation).Scan(&outcome)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", nil
	}
	return outcome, wgError(ctx, e)
}
