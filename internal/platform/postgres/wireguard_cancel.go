package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const wgCancelDomain = "apadana.wireguard.never-dispatched.v1\x00"

type wgCancelInput struct {
	OperationID        string `json:"operation_id"`
	NodeID             string `json:"node_id"`
	ResourceID         string `json:"resource_id"`
	ExpectedGeneration int64  `json:"expected_generation"`
	ExpectedRevision   int64  `json:"expected_revision"`
	Retire             bool   `json:"retire"`
}

type wgCancelRecord struct {
	input                wgCancelInput
	raw                  []byte
	digest, ensureDigest [32]byte
	user, ensure         string
	parent               *string
}

func encodeWGCancel(in wgCancelInput) ([]byte, [32]byte, error) {
	if !validID(in.OperationID) || !validID(in.NodeID) || !validID(in.ResourceID) || in.ExpectedGeneration < 1 || in.ExpectedRevision < 1 {
		return nil, [32]byte{}, ErrWGInvalid
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > 2048 {
		return nil, [32]byte{}, ErrWGInvalid
	}
	return raw, sha256.Sum256(append([]byte(wgCancelDomain), raw...)), nil
}

type wgCancelCommandState struct {
	state                  string
	attempts               int
	lease, completed, code *string
	until, finished        *time.Time
}

func (c wgCancelCommandState) neverDispatched() bool {
	return c.state == "queued" && c.attempts == 0 && c.lease == nil && c.until == nil && c.completed == nil && c.finished == nil && c.code == nil
}
func (c wgCancelCommandState) cancelled() bool {
	return c.state == "superseded" && c.attempts == 0 && c.lease == nil && c.until == nil && c.completed == nil && c.finished != nil && c.code == nil
}

type wgCancelCounter struct {
	node, user, protocol           string
	baseSequence, baseUp, baseDown int64
	sequence, up, down             int64
	baseTerminal, terminal         bool
}

func (c wgCancelCounter) boundZero(node, user string) bool {
	return c.node == node && c.user == user && c.protocol == "wireguard" && c.baseSequence == 1 && c.baseUp == 0 && c.baseDown == 0 && !c.baseTerminal && c.up == 0 && c.down == 0
}
func (c wgCancelCounter) untouched(node, user string) bool {
	return c.boundZero(node, user) && c.sequence == 1 && !c.terminal
}
func (c wgCancelCounter) closedZero(node, user string) bool {
	return c.boundZero(node, user) && c.sequence == 2 && c.terminal
}

func readWGCancel(ctx context.Context, tx pgx.Tx, operation string) (wgCancelRecord, error) {
	var r wgCancelRecord
	var node, resource string
	var lifetime string
	var generation, revision int64
	var retire bool
	var digest, ensureDigest []byte
	err := tx.QueryRow(ctx, `SELECT node_id::text,resource_id::text,user_id::text,ensure_id::text,lifetime,ensure_digest,generation,revision,retire,parent_operation_id::text,input_json,input_digest FROM wireguard_cancellations WHERE operation_id=$1`, operation).
		Scan(&node, &resource, &r.user, &r.ensure, &lifetime, &ensureDigest, &generation, &revision, &retire, &r.parent, &r.raw, &digest)
	if err != nil {
		return r, err
	}
	if len(r.raw) > 2048 || len(digest) != 32 || len(ensureDigest) != 32 || json.Unmarshal(r.raw, &r.input) != nil {
		return r, ErrWGStorage
	}
	raw, sum, err := encodeWGCancel(r.input)
	if err != nil || !bytes.Equal(raw, r.raw) || !bytes.Equal(sum[:], digest) || r.input.OperationID != operation || r.input.NodeID != node || r.input.ResourceID != resource || r.input.ExpectedGeneration != generation || r.input.ExpectedRevision != revision || r.input.Retire != retire || generation != 1 || revision != 1 || !validID(r.user) || !validID(r.ensure) || lifetime != r.ensure || operation == r.ensure || r.parent != nil && (!validID(*r.parent) || *r.parent == operation || !retire) {
		return r, ErrWGStorage
	}
	r.digest = sum
	copy(r.ensureDigest[:], ensureDigest)
	return r, nil
}

func cancelCommandState(ctx context.Context, tx pgx.Tx, id string) (wgCancelCommandState, error) {
	var c wgCancelCommandState
	err := tx.QueryRow(ctx, `SELECT state,attempts,lease_token::text,lease_until,completed_lease_token::text,finished_at,error_code FROM sync_commands WHERE id=$1`, id).
		Scan(&c.state, &c.attempts, &c.lease, &c.until, &c.completed, &c.finished, &c.code)
	return c, err
}

func cancelCounter(ctx context.Context, tx pgx.Tx, lifetime string, lock bool) (wgCancelCounter, error) {
	var c wgCancelCounter
	suffix := ""
	if lock {
		suffix = " FOR UPDATE"
	}
	err := tx.QueryRow(ctx, `SELECT node_id::text,user_id::text,protocol,baseline_sequence,baseline_upload_bytes,baseline_download_bytes,baseline_terminal,sequence,upload_bytes,download_bytes,terminal FROM accounting_lifetimes WHERE lifetime=$1`+suffix, lifetime).
		Scan(&c.node, &c.user, &c.protocol, &c.baseSequence, &c.baseUp, &c.baseDown, &c.baseTerminal, &c.sequence, &c.up, &c.down, &c.terminal)
	return c, err
}

func cancelUserBinding(ctx context.Context, tx pgx.Tx, node, resource string, current bool) (string, error) {
	rows, err := tx.Query(ctx, `SELECT user_resource_id::text,is_current FROM user_wireguard_bindings WHERE node_id=$1 AND peer_resource_id=$2 LIMIT 2 FOR SHARE`, node, resource)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var user string
	count := 0
	for rows.Next() {
		var live bool
		if err = rows.Scan(&user, &live); err != nil || current && !live {
			return "", ErrWGStorage
		}
		count++
	}
	if rows.Err() != nil || count != 1 || !validID(user) {
		return "", ErrWGStorage
	}
	return user, nil
}

func (s *WireGuardStore) verifyWGCancel(ctx context.Context, tx pgx.Tx, r wgCancelRecord) error {
	op, err := s.loadWGOperation(ctx, tx, r.ensure)
	if err != nil || op.input.Kind != "provision" || op.input.Intent == nil || op.proofID != r.ensure || op.input.NodeID != r.input.NodeID || op.input.ResourceID != r.input.ResourceID || op.proof.Envelope.Generation != 1 || op.proof.Envelope.Revision != 1 || op.proof.Digest != r.ensureDigest {
		return ErrWGStorage
	}
	state, err := cancelCommandState(ctx, tx, r.ensure)
	if err != nil || !state.cancelled() {
		return ErrWGStorage
	}
	user, err := cancelUserBinding(ctx, tx, r.input.NodeID, r.input.ResourceID, false)
	if err != nil || user != r.user {
		return ErrWGStorage
	}
	counter, err := cancelCounter(ctx, tx, r.ensure, false)
	if err != nil || !counter.closedZero(r.input.NodeID, r.user) {
		return ErrWGStorage
	}
	if r.parent != nil {
		parent, err := readWGCancel(ctx, tx, *r.parent)
		if err != nil || parent.parent != nil || parent.input.Retire || parent.ensure != r.ensure || parent.ensureDigest != r.ensureDigest || parent.user != r.user || parent.input.NodeID != r.input.NodeID || parent.input.ResourceID != r.input.ResourceID {
			return ErrWGStorage
		}
	}
	return nil
}

func (s *WireGuardStore) VerifyNeverDispatchedTx(ctx context.Context, tx pgx.Tx, node, resource, operation string) error {
	if err := s.ready(ctx, tx, true); err != nil {
		return err
	}
	if !validID(node) || !validID(resource) || !validID(operation) {
		return ErrWGInvalid
	}
	r, err := readWGCancel(ctx, tx, operation)
	if err != nil || r.input.NodeID != node || r.input.ResourceID != resource {
		return ErrWGStorage
	}
	return s.verifyWGCancel(ctx, tx, r)
}

func (s *WireGuardStore) cancelledWGInactive(ctx context.Context, tx pgx.Tx, node, resource string) error {
	var operation string
	if err := tx.QueryRow(ctx, `SELECT operation_id::text FROM wireguard_cancellations WHERE node_id=$1 AND resource_id=$2 AND NOT retire`, node, resource).Scan(&operation); err != nil {
		return ErrWGStorage
	}
	return s.VerifyNeverDispatchedTx(ctx, tx, node, resource, operation)
}

func (s *WireGuardStore) replayWGCancel(ctx context.Context, tx pgx.Tx, in wgCancelInput, raw []byte, sum [32]byte) (bool, error) {
	r, err := readWGCancel(ctx, tx, in.OperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrWGStorage
	}
	if !bytes.Equal(raw, r.raw) || sum != r.digest {
		return false, ErrWGConflict
	}
	return true, s.verifyWGCancel(ctx, tx, r)
}

func (s *WireGuardStore) CancelNeverDispatchedTx(ctx context.Context, tx pgx.Tx, node, resource, operation string, expectedGeneration, expectedRevision int64, retire bool) (WGPlacement, error) {
	if err := s.ready(ctx, tx, true); err != nil {
		return WGPlacement{}, err
	}
	in := wgCancelInput{operation, node, resource, expectedGeneration, expectedRevision, retire}
	raw, sum, err := encodeWGCancel(in)
	if err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGCancel(ctx, tx, in, raw, sum); replay || err != nil {
		if err != nil {
			return WGPlacement{}, err
		}
		current, err := lockedWGPlacement(ctx, tx, node, resource)
		if err == nil {
			err = s.ensureWGHistory(ctx, tx, current)
		}
		return current.WGPlacement, err
	}
	v, err := lockedWGPlacement(ctx, tx, node, resource)
	if err != nil {
		return WGPlacement{}, err
	}
	if replay, err := s.replayWGCancel(ctx, tx, in, raw, sum); replay || err != nil {
		if err == nil {
			err = s.ensureWGHistory(ctx, tx, v)
		}
		return v.WGPlacement, err
	}
	if expectedGeneration != 1 || expectedRevision != 1 || v.Generation != 1 || v.Revision != 1 || v.Command.ID != v.provisionID || v.Command.ID == operation || v.State != "pending" && !(v.State == "cancelled_disabled" && retire) {
		return WGPlacement{}, ErrWGConflict
	}
	op, err := s.loadWGOperation(ctx, tx, v.provisionID)
	if err != nil || op.input.Kind != "provision" || op.proofID != v.provisionID || op.input.Intent == nil || op.proof.Envelope.ID != v.Command.ID {
		return WGPlacement{}, ErrWGStorage
	}
	if err := s.ensureWGHistory(ctx, tx, v); err != nil {
		return WGPlacement{}, err
	}

	var locked string
	if err := tx.QueryRow(ctx, `SELECT resource_id::text FROM sync_resources WHERE node_id=$1 AND resource_id=$2 FOR UPDATE`, node, resource).Scan(&locked); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	var matches bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_resources WHERE node_id=$1 AND resource_id=$2 AND generation=1 AND revision=1 AND command_id=$3 AND operation='ensure' AND digest=$4 AND payload::jsonb=$5::jsonb)`, node, resource, v.Command.ID, op.proof.Digest[:], v.Command.Payload).Scan(&matches); err != nil || !matches {
		return WGPlacement{}, ErrWGConflict
	}
	if err := tx.QueryRow(ctx, `SELECT id::text FROM sync_commands WHERE id=$1 FOR UPDATE`, v.Command.ID).Scan(&locked); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	state, err := cancelCommandState(ctx, tx, v.Command.ID)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_rekeys WHERE node_id=$1 AND resource_id=$2) OR EXISTS(SELECT 1 FROM sync_commands WHERE node_id=$1 AND resource_id=$2 AND id<>$3) OR EXISTS(SELECT 1 FROM wireguard_operations WHERE node_id=$1 AND resource_id=$2 AND id<>$3)`, node, resource, v.Command.ID).Scan(&matches); err != nil || matches {
		return WGPlacement{}, ErrWGConflict
	}
	user, err := cancelUserBinding(ctx, tx, node, resource, true)
	if err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	counter, err := cancelCounter(ctx, tx, v.Command.ID, true)
	if err != nil {
		return WGPlacement{}, ErrWGStorage
	}
	var parent *string
	if v.State == "cancelled_disabled" {
		if !state.cancelled() || !counter.closedZero(node, user) {
			return WGPlacement{}, ErrWGStorage
		}
		if err := s.cancelledWGInactive(ctx, tx, node, resource); err != nil {
			return WGPlacement{}, err
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT operation_id::text FROM wireguard_cancellations WHERE node_id=$1 AND resource_id=$2 AND NOT retire`, node, resource).Scan(&id); err != nil {
			return WGPlacement{}, ErrWGStorage
		}
		parent = &id
	} else if !state.neverDispatched() || !counter.untouched(node, user) {
		return WGPlacement{}, ErrWGConflict
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1095784263,hashtext($1))`, operation); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands WHERE id=$1) OR EXISTS(SELECT 1 FROM wireguard_operations WHERE id=$1) OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE ensure_id=$1)`, operation).Scan(&matches); err != nil || matches {
		return WGPlacement{}, ErrWGConflict
	}
	if _, err := tx.Exec(ctx, `INSERT INTO wireguard_cancellations(operation_id,node_id,resource_id,user_id,ensure_id,lifetime,ensure_digest,generation,revision,retire,parent_operation_id,input_json,input_digest) VALUES($1,$2,$3,$4,$5::uuid,$5::uuid::text,$6,1,1,$7,$8,$9,$10)`, operation, node, resource, user, v.Command.ID, op.proof.Digest[:], retire, parent, raw, sum[:]); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if parent == nil {
		tag, err := tx.Exec(ctx, `UPDATE sync_commands SET state='superseded',finished_at=clock_timestamp() WHERE id=$1 AND state='queued' AND attempts=0 AND lease_token IS NULL AND lease_until IS NULL AND completed_lease_token IS NULL AND finished_at IS NULL AND error_code IS NULL`, v.Command.ID)
		if err != nil || tag.RowsAffected() != 1 {
			return WGPlacement{}, ErrWGConflict
		}
		tag, err = tx.Exec(ctx, `UPDATE accounting_lifetimes SET sequence=2,terminal=true,updated_at=clock_timestamp() WHERE lifetime=$1 AND node_id=$2 AND user_id=$3 AND protocol='wireguard' AND baseline_sequence=1 AND baseline_upload_bytes=0 AND baseline_download_bytes=0 AND NOT baseline_terminal AND sequence=1 AND upload_bytes=0 AND download_bytes=0 AND NOT terminal`, v.Command.ID, node, user)
		if err != nil || tag.RowsAffected() != 1 {
			return WGPlacement{}, ErrWGConflict
		}
	}
	v.State = "cancelled_disabled"
	if retire {
		v.State = "cancelled_retired"
	}
	if _, err := tx.Exec(ctx, `UPDATE wireguard_placements SET state=$3 WHERE node_id=$1 AND resource_id=$2`, node, resource, v.State); err != nil {
		return WGPlacement{}, wgError(ctx, err)
	}
	if err := s.VerifyNeverDispatchedTx(ctx, tx, node, resource, operation); err != nil {
		return WGPlacement{}, err
	}
	return v.WGPlacement, nil
}
