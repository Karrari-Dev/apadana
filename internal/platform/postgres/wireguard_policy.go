package postgres

import (
	"bytes"
	"context"
	"errors"
	"math"

	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

type WGPolicyBinding struct {
	UserID, NodeID, ResourceID, Lifetime, MeterEpoch string
	Generation, Revision                             int64
}
type WGPolicyState struct {
	Snapshot                                 wgpolicy.Snapshot
	CommandID                                string
	FirstObservedUnix, EffectiveDeadlineUnix int64
}

func rebindWGPolicy(p wgpolicy.Snapshot, generation int64, lifetime string) (wgpolicy.Snapshot, error) {
	if !p.Valid() {
		return wgpolicy.Snapshot{}, ErrWGInvalid
	}
	v := p.Spec()
	v.Generation = generation
	v.Lifetime = lifetime
	out, e := wgpolicy.New(v)
	if e != nil {
		return wgpolicy.Snapshot{}, ErrWGInvalid
	}
	return out, nil
}

func (s *WireGuardStore) verifyWGResumePolicy(ctx context.Context, tx pgx.Tx, in wgOperationInput, d wireguard.DecodedCommand) error {
	if in.Policy != nil {
		p, e := wgpolicy.New(*in.Policy)
		if e != nil || p.Digest() != d.Policy.Digest() {
			return ErrWGStorage
		}
		return nil
	}
	var id string
	e := tx.QueryRow(ctx, `SELECT id::text FROM sync_commands WHERE node_id=$1 AND resource_id=$2 AND generation=$3 AND revision=$4`, in.NodeID, in.ResourceID, in.ExpectedGeneration, in.ExpectedRevision).Scan(&id)
	if e != nil {
		return wgError(ctx, e)
	}
	previous, e := readWGCommandProof(ctx, tx, id)
	if e != nil {
		return e
	}
	if !previous.decoded.Policy.Valid() {
		return ErrWGStorage
	}
	expected, e := rebindWGPolicy(previous.decoded.Policy, d.Envelope.Generation, d.Envelope.ID)
	if e != nil || expected.Digest() != d.Policy.Digest() {
		return ErrWGStorage
	}
	return nil
}

func wgPolicySpent(ctx context.Context, tx pgx.Tx, user string) (int64, int64, error) {
	var up, down int64
	e := tx.QueryRow(ctx, `SELECT upload_bytes,download_bytes FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard'`, user).Scan(&up, &down)
	if errors.Is(e, pgx.ErrNoRows) {
		var unknown bool

		e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM accounting_lifetimes WHERE user_id=$1 AND protocol='wireguard')`, user).Scan(&unknown)
		if e != nil {
			return 0, 0, wgError(ctx, e)
		}
		if unknown {
			return 0, 0, ErrWGStorage
		}
		return 0, 0, nil
	}
	if e != nil {
		return 0, 0, wgError(ctx, e)
	}
	if up < 0 || down < 0 {
		return 0, 0, ErrWGStorage
	}
	return up, down, nil
}

func (s *WireGuardStore) BuildPolicyTx(ctx context.Context, tx pgx.Tx, b WGPolicyBinding, template wgpolicy.Spec) (wgpolicy.Snapshot, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return wgpolicy.Snapshot{}, e
	}
	if !validID(b.UserID) || !validID(b.NodeID) || !validID(b.ResourceID) || !validID(b.Lifetime) || !validID(b.MeterEpoch) || b.UserID == b.ResourceID || b.Generation < 1 || b.Revision < 1 {
		return wgpolicy.Snapshot{}, ErrWGInvalid
	}
	validation := template
	validation.Version = wgpolicy.Version
	validation.UserID = b.UserID
	validation.NodeID = b.NodeID
	validation.ResourceID = b.ResourceID
	validation.Lifetime = b.Lifetime
	validation.MeterEpoch = b.MeterEpoch
	validation.Generation = b.Generation
	validation.Revision = b.Revision
	validation.KnownSpentUpload = 0
	validation.KnownSpentDownload = 0
	validation.FirstObservedUnix = 0
	if validation.ExpiryMode == "first_connection" {
		validation.DeadlineUnix = 0
	}
	if _, e := wgpolicy.New(validation); e != nil {
		return wgpolicy.Snapshot{}, ErrWGInvalid
	}
	var active bool
	e := tx.QueryRow(ctx, `SELECT active AND NOT deleted FROM user_accounts WHERE resource_id=$1 FOR UPDATE`, b.UserID).Scan(&active)
	if errors.Is(e, pgx.ErrNoRows) {
		return wgpolicy.Snapshot{}, ErrWGNotFound
	}
	if e != nil {
		return wgpolicy.Snapshot{}, wgError(ctx, e)
	}
	if !active {
		return wgpolicy.Snapshot{}, ErrWGConflict
	}
	var main bool

	e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_locations WHERE id=1 AND is_main AND node_id=$2) AND EXISTS(SELECT 1 FROM user_assignments WHERE resource_id=$1 AND node_id=$2 AND desired)`, b.UserID, b.NodeID).Scan(&main)
	if e != nil {
		return wgpolicy.Snapshot{}, wgError(ctx, e)
	}
	if !main {
		return wgpolicy.Snapshot{}, ErrWGConflict
	}
	var unknownExisting bool
	e = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM accounting_protocol_totals WHERE user_id=$1 AND protocol='wireguard') AND EXISTS(SELECT 1 FROM wireguard_placements WHERE node_id=$2 AND resource_id=$3)`, b.UserID, b.NodeID, b.ResourceID).Scan(&unknownExisting)
	if e != nil {
		return wgpolicy.Snapshot{}, wgError(ctx, e)
	}
	if unknownExisting {
		return wgpolicy.Snapshot{}, ErrWGStorage
	}
	if _, e = tx.Exec(ctx, `INSERT INTO wireguard_user_meters(user_id,meter_epoch,first_observed_unix) VALUES($1,$2,0) ON CONFLICT(user_id) DO NOTHING`, b.UserID, b.MeterEpoch); e != nil {
		return wgpolicy.Snapshot{}, wgError(ctx, e)
	}
	var epoch string
	var first int64

	e = tx.QueryRow(ctx, `SELECT meter_epoch::text,first_observed_unix FROM wireguard_user_meters WHERE user_id=$1`, b.UserID).Scan(&epoch, &first)
	if e != nil {
		return wgpolicy.Snapshot{}, wgError(ctx, e)
	}
	if epoch != b.MeterEpoch {
		return wgpolicy.Snapshot{}, ErrWGConflict
	}
	up, down, e := wgPolicySpent(ctx, tx, b.UserID)
	if e != nil {
		return wgpolicy.Snapshot{}, e
	}
	v := template
	v.Version = wgpolicy.Version
	v.UserID = b.UserID
	v.NodeID = b.NodeID
	v.ResourceID = b.ResourceID
	v.Generation = b.Generation
	v.Revision = b.Revision
	v.Lifetime = b.Lifetime
	v.MeterEpoch = epoch
	v.KnownSpentUpload = up
	v.KnownSpentDownload = down
	if v.ExpiryMode == "first_connection" {
		v.FirstObservedUnix = first
		v.DeadlineUnix = 0
		if first > 0 {
			waiting := v
			waiting.FirstObservedUnix = 0
			p, e := wgpolicy.New(waiting)
			if e != nil {
				return wgpolicy.Snapshot{}, ErrWGInvalid
			}
			v.DeadlineUnix, e = p.EffectiveDeadline(first)
			if e != nil {
				return wgpolicy.Snapshot{}, ErrWGInvalid
			}
		}
	} else {
		v.FirstObservedUnix = 0
	}
	p, e := wgpolicy.New(v)
	if e != nil {
		return wgpolicy.Snapshot{}, ErrWGInvalid
	}
	return p, nil
}

func (s *WireGuardStore) ProvisionPolicyTx(ctx context.Context, tx pgx.Tx, v WGProvision, p wgpolicy.Snapshot) (WGPlacement, error) {
	if !p.Valid() {
		return WGPlacement{}, ErrWGInvalid
	}
	b := p.Spec()
	if b.NodeID != v.NodeID || b.ResourceID != v.ResourceID || b.UserID == b.ResourceID || b.Generation != 1 || b.Revision != 1 || b.Lifetime != v.CommandID {
		return WGPlacement{}, ErrWGInvalid
	}
	return s.provisionPolicy(ctx, tx, v, p)
}
func (s *WireGuardStore) verifyRequestedInitialPolicy(ctx context.Context, tx pgx.Tx, id string, p wgpolicy.Snapshot) error {
	proof, e := readWGCommandProof(ctx, tx, id)
	if e != nil {
		return e
	}
	if proof.decoded.Policy.Valid() != p.Valid() || proof.decoded.Policy.Digest() != p.Digest() {
		return ErrWGConflict
	}
	return nil
}

func (s *WireGuardStore) UpdatePolicyTx(ctx context.Context, tx pgx.Tx, id string, generation, commandRevision, policyRevision int64, p wgpolicy.Snapshot) (WGPlacement, error) {
	return s.updatePolicyTx(ctx, tx, id, generation, commandRevision, policyRevision, commandRevision, policyRevision, p)
}

func (s *WireGuardStore) updatePolicyTx(ctx context.Context, tx pgx.Tx, id string, generation, commandRevision, policyRevision, currentRevision, currentPolicy int64, p wgpolicy.Snapshot) (WGPlacement, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPlacement{}, e
	}
	if !p.Valid() || !validID(id) {
		return WGPlacement{}, ErrWGInvalid
	}
	spec := p.Spec()
	if spec.UserID == spec.ResourceID || spec.Lifetime == id {
		return WGPlacement{}, ErrWGInvalid
	}
	in := wgOperationInput{Kind: "policy", OperationID: id, NodeID: spec.NodeID, ResourceID: spec.ResourceID, ExpectedGeneration: generation, ExpectedRevision: commandRevision, ExpectedPolicyRevision: policyRevision, Policy: &spec}
	if _, _, e := encodeWGOperation(in); e != nil {
		return WGPlacement{}, e
	}
	if replay, e := s.replayWGOperation(ctx, tx, in); e != nil {
		return WGPlacement{}, e
	} else if replay {
		v, e := lockedWGPlacement(ctx, tx, spec.NodeID, spec.ResourceID)
		return v.WGPlacement, e
	}
	v, e := lockedWGPlacement(ctx, tx, spec.NodeID, spec.ResourceID)
	if e != nil {
		return WGPlacement{}, e
	}
	if e = s.ensureWGHistory(ctx, tx, v); e != nil {
		return WGPlacement{}, e
	}
	if replay, e := s.replayWGOperation(ctx, tx, in); e != nil {
		return WGPlacement{}, e
	} else if replay {
		return v.WGPlacement, nil
	}
	if v.Generation != generation || v.Revision != currentRevision || currentRevision > commandRevision || v.State != "active" && v.State != "pending" || v.Revision == math.MaxInt64 {
		return WGPlacement{}, ErrWGConflict
	}
	if busy, e := wgRekeyInFlight(ctx, tx, v.NodeID, v.ResourceID); e != nil {
		return WGPlacement{}, e
	} else if busy {
		return WGPlacement{}, ErrWGConflict
	}
	ensure, e := s.wgGenerationEnsure(ctx, tx, v.NodeID, v.ResourceID, v.Generation)
	if e != nil {
		return WGPlacement{}, e
	}
	if spec.Lifetime != ensure.proofID {
		return WGPlacement{}, ErrWGConflict
	}
	oldPolicy := int64(0)
	if v.Policy.Valid() {
		oldPolicy = v.Policy.Spec().Revision
	}
	if oldPolicy != currentPolicy || currentPolicy > policyRevision {
		return WGPlacement{}, ErrWGConflict
	}
	if e = s.validateNewPolicy(ctx, tx, p); e != nil {
		return WGPlacement{}, e
	}
	v.Policy = p
	v.Revision = commandRevision + 1
	v.State = "pending"
	v.Command, e = wgCommand(v.WGPlacement, id, "ensure")
	if e != nil {
		return WGPlacement{}, e
	}
	inserted, e := PublishTx(ctx, tx, v.Command)
	if e != nil {
		return WGPlacement{}, wgError(ctx, e)
	}
	if !inserted {
		return WGPlacement{}, ErrWGConflict
	}
	if _, e = tx.Exec(ctx, `UPDATE wireguard_placements SET revision=$3,state='pending',command_id=$4 WHERE node_id=$1 AND resource_id=$2`, v.NodeID, v.ResourceID, v.Revision, id); e != nil {
		return WGPlacement{}, wgError(ctx, e)
	}
	if e = s.recordWGOperation(ctx, tx, in, id, p); e != nil {
		return WGPlacement{}, e
	}
	return v.WGPlacement, nil
}

func (s *WireGuardStore) validateNewPolicy(ctx context.Context, tx pgx.Tx, p wgpolicy.Snapshot) error {
	b := p.Spec()
	var epoch string
	var first int64
	e := tx.QueryRow(ctx, `SELECT meter_epoch::text,first_observed_unix FROM wireguard_user_meters WHERE user_id=$1`, b.UserID).Scan(&epoch, &first)
	if e != nil {
		return wgError(ctx, e)
	}
	if epoch != b.MeterEpoch || b.ExpiryMode == "first_connection" && b.FirstObservedUnix != first {
		return ErrWGConflict
	}
	up, down, e := wgPolicySpent(ctx, tx, b.UserID)
	if e != nil {
		return e
	}
	if b.KnownSpentUpload != up || b.KnownSpentDownload != down {
		return ErrWGConflict
	}
	return nil
}

func (s *WireGuardStore) recordWGPolicyCommand(ctx context.Context, tx pgx.Tx, d wireguard.DecodedCommand, kind string) error {
	p := d.Policy
	if !p.Valid() {
		return ErrWGInvalid
	}
	b := p.Spec()
	raw := p.Canonical()
	defer clear(raw)
	digest := p.Digest()
	var oldRaw, oldDigest, oldCommand []byte
	e := tx.QueryRow(ctx, `SELECT policy_json,policy_digest,command_digest FROM wireguard_policy_commands WHERE command_id=$1`, d.Envelope.ID).Scan(&oldRaw, &oldDigest, &oldCommand)
	if e == nil {
		if !bytes.Equal(oldRaw, raw) || !bytes.Equal(oldDigest, digest[:]) || !bytes.Equal(oldCommand, d.Digest[:]) {
			return ErrWGConflict
		}
		return nil
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return wgError(ctx, e)
	}

	if kind == "provision" || kind == "policy" {
		if e = s.validateNewPolicy(ctx, tx, p); e != nil {
			return e
		}
	}
	_, e = tx.Exec(ctx, `INSERT INTO wireguard_policy_commands(command_id,user_id,node_id,resource_id,generation,command_revision,policy_revision,lifetime,meter_epoch,purpose,policy_json,policy_digest,command_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, d.Envelope.ID, b.UserID, b.NodeID, b.ResourceID, b.Generation, d.Envelope.Revision, b.Revision, b.Lifetime, b.MeterEpoch, d.Purpose, raw, digest[:], d.Digest[:])
	if e != nil {
		return wgError(ctx, e)
	}
	var oldID string
	var oldGen, oldCmd, oldRev int64
	var previous []byte
	e = tx.QueryRow(ctx, `SELECT h.command_id::text,c.generation,c.command_revision,c.policy_revision,c.policy_json FROM wireguard_policy_heads h JOIN wireguard_policy_commands c ON c.command_id=h.command_id WHERE h.node_id=$1 AND h.resource_id=$2 FOR UPDATE OF h`, b.NodeID, b.ResourceID).Scan(&oldID, &oldGen, &oldCmd, &oldRev, &previous)
	if e == nil {
		old, e := wgpolicy.Decode(previous)
		if e != nil {
			return ErrWGStorage
		}
		o := old.Spec()
		if o.UserID != b.UserID || o.MeterEpoch != b.MeterEpoch || b.Generation < oldGen || b.Generation > oldGen+1 || b.Revision < oldRev || b.KnownSpentUpload < o.KnownSpentUpload || b.KnownSpentDownload < o.KnownSpentDownload {
			return ErrWGConflict
		}
		if b.Generation == oldGen {
			if d.Envelope.Revision <= oldCmd {
				return ErrWGConflict
			}
			if b.Revision == oldRev && p.Digest() != old.Digest() {
				return ErrWGConflict
			}
			if kind != "policy" && p.Digest() != old.Digest() {
				return ErrWGConflict
			}
		} else {
			if d.Envelope.Revision != 1 || d.Purpose != "peer" || (kind != "resume" && kind != "rekey_apply" && kind != "recover_epoch") {
				return ErrWGConflict
			}
			op, e := s.loadWGOperationCore(ctx, tx, d.Envelope.ID)
			if e != nil {
				return e
			}
			if op.input.Policy != nil {
				exp, e := wgpolicy.New(*op.input.Policy)
				if e != nil || exp.Digest() != p.Digest() || b.Revision != oldRev+1 {
					return ErrWGConflict
				}
			} else {
				expected, e := rebindWGPolicy(old, b.Generation, b.Lifetime)
				if e != nil || expected.Digest() != p.Digest() {
					return ErrWGConflict
				}
			}
		}
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return wgError(ctx, e)
	} else if b.Revision != 1 {
		return ErrWGConflict
	}
	_, e = tx.Exec(ctx, `INSERT INTO wireguard_policy_heads(node_id,resource_id,command_id) VALUES($1,$2,$3) ON CONFLICT(node_id,resource_id) DO UPDATE SET command_id=excluded.command_id`, b.NodeID, b.ResourceID, d.Envelope.ID)
	return wgError(ctx, e)
}

func (s *WireGuardStore) verifyWGPolicyCommand(ctx context.Context, tx pgx.Tx, d wireguard.DecodedCommand) error {
	p := d.Policy
	if !p.Valid() {
		return ErrWGStorage
	}
	b := p.Spec()
	var raw, sum, cmd []byte
	var user, node, resource, lifetime, epoch, purpose string
	var gen, rev, policyRev int64
	e := tx.QueryRow(ctx, `SELECT user_id::text,node_id::text,resource_id::text,generation,command_revision,policy_revision,lifetime,meter_epoch::text,purpose,policy_json,policy_digest,command_digest FROM wireguard_policy_commands WHERE command_id=$1`, d.Envelope.ID).Scan(&user, &node, &resource, &gen, &rev, &policyRev, &lifetime, &epoch, &purpose, &raw, &sum, &cmd)
	if e != nil {
		return wgError(ctx, e)
	}
	stored, e := wgpolicy.Decode(raw)
	digest := p.Digest()
	if e != nil || stored.Digest() != digest || !bytes.Equal(raw, p.Canonical()) || !bytes.Equal(sum, digest[:]) || !bytes.Equal(cmd, d.Digest[:]) || user != b.UserID || node != b.NodeID || resource != b.ResourceID || gen != b.Generation || rev != d.Envelope.Revision || policyRev != b.Revision || lifetime != b.Lifetime || epoch != b.MeterEpoch || purpose != d.Purpose {
		return ErrWGStorage
	}
	return nil
}

func (s *WireGuardStore) verifyWGPolicyOperation(ctx context.Context, tx pgx.Tx, in wgOperationInput, id string, d wireguard.DecodedCommand) (wireguard.DecodedCommand, error) {
	if in.Policy == nil || id != in.OperationID || d.Purpose != "policy" || !d.Policy.Valid() || d.Envelope.Operation != "ensure" || d.Envelope.Generation != in.ExpectedGeneration || d.Envelope.Revision != in.ExpectedRevision+1 {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	p, e := wgpolicy.New(*in.Policy)
	if e != nil || p.Digest() != d.Policy.Digest() {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	ensure, e := s.wgGenerationEnsure(ctx, tx, d.Envelope.NodeID, d.Envelope.ResourceID, d.Envelope.Generation)
	if e != nil {
		return wireguard.DecodedCommand{}, e
	}
	a, b := ensure.proof.Peer, d.Peer
	if p.Spec().Lifetime != ensure.proofID || a.InterfaceID != b.InterfaceID || a.PublicKey != b.PublicKey || a.AddressIPv4 != b.AddressIPv4 || a.CredentialRevision != b.CredentialRevision || a.PresharedKeyRef == nil || b.PresharedKeyRef == nil || *a.PresharedKeyRef != *b.PresharedKeyRef {
		return wireguard.DecodedCommand{}, ErrWGStorage
	}
	return d, nil
}

func (s *WireGuardStore) ReadPolicyTx(ctx context.Context, tx pgx.Tx, node, resource string) (WGPolicyState, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPolicyState{}, e
	}
	if !validID(node) || !validID(resource) {
		return WGPolicyState{}, ErrWGInvalid
	}
	var id string
	var first int64
	e := tx.QueryRow(ctx, `SELECT h.command_id::text,m.first_observed_unix FROM wireguard_policy_heads h JOIN wireguard_placements p ON p.node_id=h.node_id AND p.resource_id=h.resource_id AND p.command_id=h.command_id JOIN wireguard_policy_commands c ON c.command_id=h.command_id JOIN wireguard_user_meters m ON m.user_id=c.user_id AND m.meter_epoch=c.meter_epoch WHERE h.node_id=$1 AND h.resource_id=$2`, node, resource).Scan(&id, &first)
	if errors.Is(e, pgx.ErrNoRows) {
		return WGPolicyState{}, ErrWGNotFound
	}
	if e != nil {
		return WGPolicyState{}, wgError(ctx, e)
	}
	proof, e := readWGCommandProof(ctx, tx, id)
	if e != nil {
		return WGPolicyState{}, e
	}
	if proof.decoded.Envelope.NodeID != node || proof.decoded.Envelope.ResourceID != resource {
		return WGPolicyState{}, ErrWGStorage
	}
	if e = s.verifyWGPolicyCommand(ctx, tx, proof.decoded); e != nil {
		return WGPolicyState{}, e
	}
	p := proof.decoded.Policy
	observed := int64(0)
	if p.Spec().ExpiryMode == "first_connection" {
		observed = first
	}
	deadline, e := p.EffectiveDeadline(observed)
	if e != nil {
		return WGPolicyState{}, ErrWGStorage
	}
	return WGPolicyState{Snapshot: p, CommandID: id, FirstObservedUnix: first, EffectiveDeadlineUnix: deadline}, nil
}

func (s *WireGuardStore) ObservePolicyFirstUseTx(ctx context.Context, tx pgx.Tx, node, resource string, generation, revision, observed int64) (WGPolicyState, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPolicyState{}, e
	}
	if !validID(node) || !validID(resource) || generation < 1 || revision < 1 || observed < 1 || observed > 253402300799 {
		return WGPolicyState{}, ErrWGInvalid
	}
	v, e := lockedWGPlacement(ctx, tx, node, resource)
	if e != nil {
		return WGPolicyState{}, e
	}
	state, e := s.ReadPolicyTx(ctx, tx, node, resource)
	if e != nil {
		return WGPolicyState{}, e
	}
	b := state.Snapshot.Spec()
	if v.Generation != generation || b.Generation != generation || b.Revision != revision || b.ExpiryMode != "first_connection" {
		return WGPolicyState{}, ErrWGConflict
	}
	var positive bool
	e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM accounting_lifetimes WHERE lifetime=$1 AND node_id=$2 AND user_id=$3 AND protocol='wireguard' AND (upload_bytes>baseline_upload_bytes OR download_bytes>baseline_download_bytes))`, b.Lifetime, node, b.UserID).Scan(&positive)
	if e != nil {
		return WGPolicyState{}, wgError(ctx, e)
	}
	if !positive {
		return WGPolicyState{}, ErrWGConflict
	}
	var first int64
	e = tx.QueryRow(ctx, `SELECT first_observed_unix FROM wireguard_user_meters WHERE user_id=$1 AND meter_epoch=$2 FOR UPDATE`, b.UserID, b.MeterEpoch).Scan(&first)
	if e != nil {
		return WGPolicyState{}, wgError(ctx, e)
	}
	if first == 0 {
		if _, e = state.Snapshot.EffectiveDeadline(observed); e != nil {
			return WGPolicyState{}, ErrWGInvalid
		}
		if _, e = tx.Exec(ctx, `UPDATE wireguard_user_meters SET first_observed_unix=$3 WHERE user_id=$1 AND meter_epoch=$2 AND first_observed_unix=0`, b.UserID, b.MeterEpoch, observed); e != nil {
			return WGPolicyState{}, wgError(ctx, e)
		}
	}
	return s.ReadPolicyTx(ctx, tx, node, resource)
}
