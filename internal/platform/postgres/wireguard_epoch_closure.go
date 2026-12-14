package postgres

import (
	"apadana.local/apadana/internal/domain/wgpolicy"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"io"
)

type epochCloseInput struct {
	OperationID        string `json:"operation_id"`
	NodeID             string `json:"node_id"`
	ResourceID         string `json:"resource_id"`
	ExpectedGeneration int64  `json:"expected_generation"`
	ExpectedRevision   int64  `json:"expected_revision"`
	LossDigest         string `json:"loss_digest"`
	Retire             bool   `json:"retire"`
	ParentOperationID  string `json:"parent_operation_id,omitempty"`
}
type epochCloseRow struct {
	input                       epochCloseInput
	raw                         []byte
	digest, loss, commandDigest [32]byte
	user, commandID             string
}

func encodeEpochClose(v epochCloseInput) ([]byte, [32]byte, error) {
	d, e := hex.DecodeString(v.LossDigest)
	if !validID(v.OperationID) || !validID(v.NodeID) || !validID(v.ResourceID) || v.ExpectedGeneration < 1 || v.ExpectedRevision < 1 || e != nil || len(d) != 32 || hex.EncodeToString(d) != v.LossDigest || v.LossDigest == string(bytes.Repeat([]byte("0"), 64)) || v.ParentOperationID != "" && (!validID(v.ParentOperationID) || !v.Retire || v.ParentOperationID == v.OperationID) {
		return nil, [32]byte{}, ErrWGInvalid
	}
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 2048 {
		return nil, [32]byte{}, ErrWGInvalid
	}
	sum := sha256.Sum256(append([]byte("apadana.wireguard.epoch-close.v1\x00"), raw...))
	return raw, sum, nil
}
func readEpochClose(ctx context.Context, tx pgx.Tx, id string) (epochCloseRow, error) {
	var v epochCloseRow
	var node, res string
	var gen, rev int64
	var retired bool
	var parent *string
	var input, sum, loss, command []byte
	e := tx.QueryRow(ctx, `SELECT node_id::text,resource_id::text,user_id::text,generation,revision,retire,parent_operation_id::text,input_json,input_digest,loss_digest,command_id::text,command_digest FROM wireguard_epoch_closures WHERE operation_id=$1`, id).Scan(&node, &res, &v.user, &gen, &rev, &retired, &parent, &input, &sum, &loss, &v.commandID, &command)
	if e != nil {
		return v, e
	}
	if len(input) > 2048 || len(sum) != 32 || len(loss) != 32 || len(command) != 32 {
		return v, ErrWGStorage
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	if dec.Decode(&v.input) != nil {
		return v, ErrWGStorage
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return v, ErrWGStorage
	}
	raw, d, e := encodeEpochClose(v.input)
	if e != nil || !bytes.Equal(raw, input) || !bytes.Equal(sum, d[:]) || v.input.OperationID != id || v.input.NodeID != node || v.input.ResourceID != res || v.input.ExpectedGeneration != gen || v.input.ExpectedRevision != rev || v.input.Retire != retired || (parent == nil) != (v.input.ParentOperationID == "") || parent != nil && *parent != v.input.ParentOperationID || v.input.LossDigest != hex.EncodeToString(loss) {
		return v, ErrWGStorage
	}
	v.raw = raw
	v.digest = d
	copy(v.loss[:], loss)
	copy(v.commandDigest[:], command)
	return v, nil
}
func (s *WireGuardStore) verifyEpochClose(ctx context.Context, tx pgx.Tx, v epochCloseRow) error {
	f, user, _, e := s.readEpochLoss(ctx, tx, v.input.NodeID, v.loss)
	if e != nil {
		return e
	}
	proof, e := readWGCommandProof(ctx, tx, v.commandID)
	if e != nil {
		return e
	}
	d := proof.decoded
	if user != v.user || f.Resource.ResourceID != v.input.ResourceID || f.Resource.Generation != v.input.ExpectedGeneration || d.Envelope.NodeID != v.input.NodeID || d.Envelope.ResourceID != v.input.ResourceID || d.Envelope.Generation != v.input.ExpectedGeneration || d.Envelope.Revision != v.input.ExpectedRevision || d.Digest != v.commandDigest || d.Peer.PublicKey != f.Resource.PublicKey || d.Peer.AddressIPv4.String() != f.Resource.AddressIPv4 || d.Peer.CredentialRevision != f.Resource.CredentialRevision {
		return ErrWGStorage
	}
	if v.input.ParentOperationID != "" {
		parent, e := readEpochClose(ctx, tx, v.input.ParentOperationID)
		if e != nil || parent.input.Retire || parent.input.ParentOperationID != "" || parent.loss != v.loss || parent.user != v.user || parent.commandID != v.commandID || parent.commandDigest != v.commandDigest {
			return ErrWGStorage
		}
	}
	return nil
}
func (s *WireGuardStore) VerifyNativeEpochClosureTx(ctx context.Context, tx pgx.Tx, node, res, operation string) error {
	if e := s.ready(ctx, tx, true); e != nil {
		return e
	}
	if !validID(node) || !validID(res) || !validID(operation) {
		return ErrWGInvalid
	}
	v, e := readEpochClose(ctx, tx, operation)
	if e != nil {
		return wgError(ctx, e)
	}
	if v.input.NodeID != node || v.input.ResourceID != res {
		return ErrWGConflict
	}
	return s.verifyEpochClose(ctx, tx, v)
}

func EpochClosureIdentity(loss [32]byte, retire bool) string {
	if loss == ([32]byte{}) {
		return ""
	}
	raw := append([]byte("apadana.wireguard.epoch-close-id.v1\x00"), loss[:]...)
	if retire {
		raw = append(raw, 1)
	} else {
		raw = append(raw, 0)
	}
	h := sha256.Sum256(raw)
	h[6] = (h[6] & 15) | 0x80
	h[8] = (h[8] & 63) | 0x80
	x := hex.EncodeToString(h[:16])
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

func (s *WireGuardStore) CloseNativeEpochTx(ctx context.Context, tx pgx.Tx, node, res, operation string, gen, rev int64, retire bool) (WGPlacement, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPlacement{}, e
	}
	if !validID(node) || !validID(res) || !validID(operation) || gen < 1 || rev < 1 {
		return WGPlacement{}, ErrWGInvalid
	}
	prior, e := readEpochClose(ctx, tx, operation)
	if e == nil {
		if prior.input.NodeID != node || prior.input.ResourceID != res || prior.input.ExpectedGeneration != gen || prior.input.ExpectedRevision != rev || prior.input.Retire != retire {
			return WGPlacement{}, ErrWGConflict
		}
		if e = s.verifyEpochClose(ctx, tx, prior); e != nil {
			return WGPlacement{}, e
		}
		return s.GetTx(ctx, tx, node, res)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return WGPlacement{}, wgError(ctx, e)
	}
	var loss []byte
	var user string
	e = tx.QueryRow(ctx, `SELECT digest,user_id::text FROM wireguard_native_epoch_losses WHERE node_id=$1 AND resource_id=$2 AND generation=$3 ORDER BY recorded_at,digest LIMIT 1`, node, res, gen).Scan(&loss, &user)
	if e != nil {
		return WGPlacement{}, wgError(ctx, e)
	}
	if len(loss) != 32 {
		return WGPlacement{}, ErrWGStorage
	}
	var account int64
	if e = tx.QueryRow(ctx, `SELECT id FROM user_accounts WHERE resource_id=$1 FOR UPDATE`, user).Scan(&account); e != nil {
		return WGPlacement{}, wgError(ctx, e)
	}

	prior, e = readEpochClose(ctx, tx, operation)
	if e == nil {
		if prior.input.NodeID != node || prior.input.ResourceID != res || prior.input.ExpectedGeneration != gen || prior.input.ExpectedRevision != rev || prior.input.Retire != retire {
			return WGPlacement{}, ErrWGConflict
		}
		if e = s.verifyEpochClose(ctx, tx, prior); e != nil {
			return WGPlacement{}, e
		}
		return s.GetTx(ctx, tx, node, res)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return WGPlacement{}, wgError(ctx, e)
	}
	v, e := lockedWGPlacement(ctx, tx, node, res)
	if e != nil {
		return WGPlacement{}, e
	}
	if v.Generation != gen || v.Revision != rev || v.State == "epoch_retired" || v.State == "retired" || v.State == "cancelled_retired" || v.State == "epoch_disabled" && !retire {
		return WGPlacement{}, ErrWGConflict
	}
	if busy, e := wgRekeyInFlight(ctx, tx, node, res); e != nil {
		return WGPlacement{}, e
	} else if busy {
		return WGPlacement{}, ErrWGConflict
	}
	input := epochCloseInput{OperationID: operation, NodeID: node, ResourceID: res, ExpectedGeneration: gen, ExpectedRevision: rev, LossDigest: hex.EncodeToString(loss), Retire: retire}
	if v.State == "epoch_disabled" {
		if e = tx.QueryRow(ctx, `SELECT operation_id::text FROM wireguard_epoch_closures WHERE node_id=$1 AND resource_id=$2 AND generation=$3 AND NOT retire`, node, res, gen).Scan(&input.ParentOperationID); e != nil {
			return WGPlacement{}, wgError(ctx, e)
		}
	}
	raw, sum, e := encodeEpochClose(input)
	if e != nil {
		return WGPlacement{}, e
	}
	_, cmdDigest, e := normalize(v.Command)
	if e != nil {
		return WGPlacement{}, ErrWGStorage
	}
	var parent any
	if input.ParentOperationID != "" {
		parent = input.ParentOperationID
	}
	_, e = tx.Exec(ctx, `INSERT INTO wireguard_epoch_closures(operation_id,loss_digest,node_id,resource_id,user_id,generation,revision,command_id,command_digest,retire,parent_operation_id,input_json,input_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, operation, loss, node, res, user, gen, rev, v.Command.ID, cmdDigest, retire, parent, raw, sum[:])
	if e != nil {
		return WGPlacement{}, wgError(ctx, e)
	}
	state := "epoch_disabled"
	if retire {
		state = "epoch_retired"
	}
	_, e = tx.Exec(ctx, `UPDATE wireguard_placements SET state=$3 WHERE node_id=$1 AND resource_id=$2`, node, res, state)
	if e != nil {
		return WGPlacement{}, wgError(ctx, e)
	}
	v.State = state
	return v.WGPlacement, nil
}

func (s *WireGuardStore) RepairNativeEpochClosureTx(ctx context.Context, tx pgx.Tx, node string, digest [32]byte) (bool, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return false, e
	}
	if !validID(node) || digest == ([32]byte{}) {
		return false, ErrWGInvalid
	}
	f, user, outcome, e := s.readEpochLoss(ctx, tx, node, digest)
	if e != nil {
		return false, e
	}
	if outcome == "historical" {
		return false, nil
	}
	var id int64
	if e = tx.QueryRow(ctx, `SELECT id FROM user_accounts WHERE resource_id=$1 FOR UPDATE`, user).Scan(&id); e != nil {
		return false, wgError(ctx, e)
	}
	var negative, retire bool
	e = tx.QueryRow(ctx, `SELECT u.deleted OR NOT u.active OR NOT COALESCE((u.policy->>'wireguard_enabled')::boolean,false) OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=$2 AND a.desired),u.deleted OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=$2 AND a.desired) FROM user_accounts u WHERE u.resource_id=$1`, user, node).Scan(&negative, &retire)
	if e != nil {
		return false, wgError(ctx, e)
	}
	if !negative {
		return false, nil
	}
	v, e := lockedWGPlacement(ctx, tx, node, f.Resource.ResourceID)
	if e != nil {
		return false, e
	}
	if v.Generation != f.Resource.Generation || v.State == "epoch_retired" || v.State == "epoch_disabled" && !retire || v.State == "retired" || v.State == "cancelled_retired" {
		return false, nil
	}
	if busy, e := wgRekeyInFlight(ctx, tx, node, v.ResourceID); e != nil {
		return false, e
	} else if busy {
		return false, nil
	}
	_, e = s.CloseNativeEpochTx(ctx, tx, node, v.ResourceID, EpochClosureIdentity(digest, retire), v.Generation, v.Revision, retire)
	return e == nil, e
}
func (s *WireGuardStore) epochInactiveClosure(ctx context.Context, tx pgx.Tx, node, res string, gen int64) (epochCloseRow, error) {
	var id string
	e := tx.QueryRow(ctx, `SELECT operation_id::text FROM wireguard_epoch_closures WHERE node_id=$1 AND resource_id=$2 AND generation=$3 AND NOT retire`, node, res, gen).Scan(&id)
	if e != nil {
		return epochCloseRow{}, wgError(ctx, e)
	}
	row, e := readEpochClose(ctx, tx, id)
	if e != nil {
		return row, wgError(ctx, e)
	}
	return row, s.verifyEpochClose(ctx, tx, row)
}

func (s *WireGuardStore) ResumeEpochPolicyTx(ctx context.Context, tx pgx.Tx, intent WGProvision, gen, rev int64, policy wgpolicy.Snapshot) (WGPlacement, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return WGPlacement{}, e
	}
	if !validWGIntent(intent) || gen < 1 || rev < 1 || !policy.Valid() {
		return WGPlacement{}, ErrWGInvalid
	}
	close, e := s.epochInactiveClosure(ctx, tx, intent.NodeID, intent.ResourceID, gen)
	if e != nil {
		return WGPlacement{}, e
	}
	if close.input.ExpectedRevision != rev {
		return WGPlacement{}, ErrWGConflict
	}
	plan, e := s.nativeEpochRecoveryPlanTx(ctx, tx, intent.NodeID, close.loss, close.input.OperationID)
	if e != nil {
		return WGPlacement{}, e
	}
	if plan.Fence.Generation != gen || plan.Fence.CommandRevision != rev {
		return WGPlacement{}, ErrWGConflict
	}
	out, e := s.recoverNativeEpochTx(ctx, tx, intent.NodeID, close.loss, plan.Fence, intent, policy, close.input.OperationID)
	if e != nil {
		return WGPlacement{}, e
	}
	if out.Outcome != "queued" && out.Outcome != "replay" {
		return WGPlacement{}, ErrWGConflict
	}
	return out.Placement, nil
}

func (s *WireGuardStore) FinalizeNativeEpochClosuresTx(ctx context.Context, tx pgx.Tx, node string, limit int) (int, error) {
	if e := s.ready(ctx, tx, true); e != nil {
		return 0, e
	}
	if !validID(node) || limit < 1 || limit > 4 {
		return 0, ErrWGInvalid
	}
	rows, e := tx.Query(ctx, `SELECT l.digest FROM wireguard_native_epoch_losses l JOIN wireguard_placements p ON p.node_id=l.node_id AND p.resource_id=l.resource_id AND p.generation=l.generation JOIN user_accounts u ON u.resource_id=l.user_id WHERE l.node_id=$1 AND l.outcome<>'historical' AND p.state NOT IN('epoch_retired','retired','cancelled_retired') AND (p.state<>'epoch_disabled' OR u.deleted OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=l.node_id AND a.desired)) AND (u.deleted OR NOT u.active OR NOT COALESCE((u.policy->>'wireguard_enabled')::boolean,false) OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=l.node_id AND a.desired)) AND NOT EXISTS(SELECT 1 FROM wireguard_rekeys r WHERE r.node_id=l.node_id AND r.resource_id=l.resource_id AND r.phase<>'active') ORDER BY l.user_id,l.resource_id LIMIT $2`, node, limit)
	if e != nil {
		return 0, wgError(ctx, e)
	}
	list := [][32]byte{}
	for rows.Next() {
		var raw []byte
		if e = rows.Scan(&raw); e != nil {
			rows.Close()
			return 0, wgError(ctx, e)
		}
		if len(raw) != 32 {
			rows.Close()
			return 0, ErrWGStorage
		}
		var d [32]byte
		copy(d[:], raw)
		list = append(list, d)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, wgError(ctx, e)
	}
	count := 0
	for _, d := range list {
		done, e := s.RepairNativeEpochClosureTx(ctx, tx, node, d)
		if e != nil {
			return count, e
		}
		if done {
			count++
		}
	}
	return count, nil
}
