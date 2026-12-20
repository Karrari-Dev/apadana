package wgservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"apadana.local/apadana/internal/domain/accounting"
	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

type MutationResult struct {
	Account users.Account
	Replay  bool
}
type ChangeInput struct {
	resetDuration      bool
	Username           users.Field[string]
	Note               users.Field[*string]
	Tags               users.Field[[]string]
	Active             users.Field[bool]
	NodeIDs            users.Field[[]int64]
	Policy             users.PolicyChange
	OpenVPNPassword    []byte
	AnyConnectPassword []byte
	L2TPPassword       []byte
	TieredSpeed        *TieredSpeedInput
}

func (in ChangeInput) Credentials() []string {
	var names []string
	if len(in.AnyConnectPassword) > 0 {
		names = append(names, "anyconnect")
	}
	if len(in.L2TPPassword) > 0 {
		names = append(names, "l2tp")
	}
	if len(in.OpenVPNPassword) > 0 {
		names = append(names, "openvpn")
	}
	return names
}

const (
	UsersOwnerMine int64 = -1
	UsersOwnerAll  int64 = -2
)

type ListFilter struct {
	Limit, Offset     int
	Search            string
	Status, Protocols []string
	NodeIDs           []int64
	Owner             int64
	OnlineIDs         []int64
}
type actionControl struct {
	OperationID          string               `json:"operation_id"`
	Kind                 string               `json:"kind"`
	UserID               int64                `json:"user_id"`
	ExpectedRevision     int64                `json:"expected_revision"`
	PatchDigest          string               `json:"patch_digest"`
	ResetDuration        bool                 `json:"reset_duration,omitempty"`
	NodeSelectors        users.Field[[]int64] `json:"node_selectors"`
	NodeID               int64                `json:"node_id"`
	ExpectedGeneration   int64                `json:"expected_generation"`
	ExpectedPeerRevision int64                `json:"expected_peer_revision"`
}
type mutationRequest struct {
	control            actionControl
	raw                []byte
	change             users.Change
	openVPNPassword    []byte
	anyConnectPassword []byte
	l2tpPassword       []byte
	deferred           bool
	removeAll          bool
	target             *users.Intent
	tieredSpeed        *TieredSpeedInput
}
type placementIntent struct {
	node, peer, action           string
	before                       *postgres.WGPlacement
	prepared                     postgres.WGProvision
	commandID                    string
	meterEpoch                   string
	pskEnvelope, privateEnvelope secretbox.Envelope
}
type mutationSnapshot struct {
	before     users.Account
	after      users.Intent
	placements []placementIntent
}
type actionProofs struct {
	parents       []string
	parentDigests [][]byte
	futures       []string
	futureDigests [][]byte
	futureParents []string
	cancellations []string
	epochClosures []string
}

func encodeControl(c actionControl) ([]byte, error) {
	if !wire.ValidID(c.OperationID) || !publicID(c.UserID) || c.ExpectedRevision < 1 || (c.Kind != "change" && c.Kind != "delete" && c.Kind != "rekey" && c.Kind != "retry" && c.Kind != "hold") {
		return nil, ErrInvalid
	}
	if c.ResetDuration && c.Kind != "change" {
		return nil, ErrInvalid
	}
	if c.Kind == "change" {
		d, err := hex.DecodeString(c.PatchDigest)
		if err != nil || len(d) != 32 || hex.EncodeToString(d) != c.PatchDigest {
			return nil, ErrInvalid
		}
	} else if c.PatchDigest != "" || c.NodeSelectors.Present {
		return nil, ErrInvalid
	}
	if c.Kind == "rekey" || c.Kind == "retry" {
		if !publicID(c.NodeID) || c.ExpectedGeneration < 1 || c.ExpectedPeerRevision < 1 {
			return nil, ErrInvalid
		}
	} else if c.NodeID != 0 || c.ExpectedGeneration != 0 || c.ExpectedPeerRevision != 0 {
		return nil, ErrInvalid
	}
	if c.NodeSelectors.Present {
		nodes, err := publicNodes(c.NodeSelectors.Value)
		if err != nil {
			return nil, err
		}
		c.NodeSelectors.Value = nodes
	} else {
		c.NodeSelectors.Value = nil
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > 8192 {
		return nil, ErrInvalid
	}
	return raw, nil
}
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func enabled(i users.Intent) bool { return i.Active && i.Policy.WireGuardEnabled }

func (s *Service) changeRequest(ctx context.Context, op string, id, revision int64, input ChangeInput) (mutationRequest, error) {
	if input.resetDuration && (!input.Policy.ExpiryType.Present || input.Policy.ExpiryType.Value != "duration_days" || !input.Policy.ExpiryDays.Present || input.Policy.ExpiryDays.Value == nil) {
		return mutationRequest{}, ErrInvalid
	}
	if !credentialPassword(input.OpenVPNPassword) || !credentialPassword(input.AnyConnectPassword) || !l2tpCredential(input.L2TPPassword) {
		return mutationRequest{}, ErrInvalid
	}
	c := users.Change{OperationID: op, Username: input.Username, Note: input.Note, Tags: input.Tags, Active: input.Active, Policy: input.Policy, Credentials: input.Credentials()}
	selectors := users.Field[[]int64]{}
	if input.NodeIDs.Present {
		ids, err := publicNodes(input.NodeIDs.Value)
		if err != nil {
			return mutationRequest{}, err
		}
		selectors = users.Field[[]int64]{Present: true, Value: ids}
		c.NodeIDs.Present = true
		c.NodeIDs.Value = make([]string, 0, len(ids))
		panel := ""
		chosen := make([]users.Location, 0, len(ids))
		for _, public := range ids {
			l, err := s.users.GetLocation(ctx, public)
			if err != nil {
				return mutationRequest{}, serviceError(ctx, err)
			}
			if l.Main {
				panel = l.NodeID
			}
			chosen = append(chosen, l)
		}
		c.NodeIDs.Value = orderedNodeIDs(nodeUUIDs(chosen), panel)
	}
	c, raw, err := users.CanonicalChange(c)
	if err != nil {
		return mutationRequest{}, ErrInvalid
	}
	sum := sha256.Sum256(raw)
	control := actionControl{OperationID: op, Kind: "change", UserID: id, ExpectedRevision: revision, PatchDigest: hex.EncodeToString(sum[:]), NodeSelectors: selectors, ResetDuration: input.resetDuration}
	encoded, err := encodeControl(control)
	return mutationRequest{control: control, raw: encoded, change: c, openVPNPassword: append([]byte(nil), input.OpenVPNPassword...), anyConnectPassword: append([]byte(nil), input.AnyConnectPassword...), l2tpPassword: append([]byte(nil), input.L2TPPassword...), tieredSpeed: input.TieredSpeed}, err
}
func (s *Service) Get(ctx context.Context, hash [32]byte, id int64) (users.Account, error) {
	if err := s.ready(ctx, hash); err != nil {
		return users.Account{}, err
	}
	if !publicID(id) {
		return users.Account{}, ErrInvalid
	}
	var result users.Account
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		result, err = s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if err = s.ownAccount(actor, result.OwnerID); err != nil {
			return err
		}
		return ctx.Err()
	})
	if err != nil {
		return users.Account{}, serviceError(ctx, err)
	}
	return result, nil
}
func (s *Service) List(ctx context.Context, hash [32]byte, filter ListFilter) (users.Page, error) {
	if err := s.ready(ctx, hash); err != nil {
		return users.Page{}, err
	}
	if filter.Limit < 1 || filter.Limit > 200 || filter.Offset < 0 || filter.Offset > 1000000 || len(filter.NodeIDs) > 50 || filter.Owner < UsersOwnerAll || filter.Owner > 9007199254740991 {
		return users.Page{}, ErrInvalid
	}
	var result users.Page
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		owner, err := selectedUsersOwner(ctx, tx, actor.Role, actor.ID, filter.Owner)
		if err != nil {
			return err
		}
		f := users.Filter{Limit: filter.Limit, Offset: filter.Offset, Search: filter.Search, Status: filter.Status, Protocols: filter.Protocols, OwnerID: owner, OnlineIDs: filter.OnlineIDs}
		if len(filter.NodeIDs) > 0 {
			ids, err := publicNodes(filter.NodeIDs)
			if err != nil {
				return err
			}
			for _, id := range ids {
				l, err := s.users.GetLocationTx(ctx, tx, id)
				if err != nil {
					return err
				}
				f.NodeIDs = append(f.NodeIDs, l.NodeID)
			}
		}
		result, err = s.users.ListTx(ctx, tx, f)
		if err != nil {
			return err
		}
		if actor.Role == "admin" && filter.Owner == UsersOwnerAll && len(result.Items) > 0 {
			ids := make([]int64, 0, len(result.Items))
			for _, user := range result.Items {
				ids = append(ids, user.OwnerID)
			}
			rows, err := tx.Query(ctx, `SELECT a.id, a.username FROM identity_admins a JOIN resellers r ON r.id=a.id WHERE a.role='reseller' AND a.id=ANY($1)`, ids)
			if err != nil {
				return err
			}
			defer rows.Close()
			result.OwnerLabels = make(map[int64]string)
			for rows.Next() {
				var id int64
				var name string
				if err := rows.Scan(&id, &name); err != nil {
					return err
				}
				result.OwnerLabels[id] = name
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return users.Page{}, serviceError(ctx, err)
	}
	return result, nil
}

func selectedUsersOwner(ctx context.Context, tx pgx.Tx, role string, id, owner int64) (int64, error) {
	switch {
	case role == "reseller":
		if owner != 0 && owner != UsersOwnerMine {
			return 0, ErrForbidden
		}
		return id, nil
	case owner == UsersOwnerMine:
		return id, nil
	case owner > 0:
		var allowed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM resellers r JOIN identity_admins a ON a.id=r.id WHERE r.id=$1 AND a.role='reseller')`, owner).Scan(&allowed); err != nil {
			return 0, err
		}
		if !allowed {
			return 0, ErrNotFound
		}
		return owner, nil
	default:
		return 0, nil
	}
}

func (s *Service) UserStats(ctx context.Context, hash [32]byte, owner int64, onlineIDs []int64) (users.Stats, error) {
	if err := s.ready(ctx, hash); err != nil {
		return users.Stats{}, err
	}
	if owner < UsersOwnerAll || owner > 9007199254740991 {
		return users.Stats{}, ErrInvalid
	}
	var out users.Stats
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		id, err := selectedUsersOwner(ctx, tx, actor.Role, actor.ID, owner)
		if err != nil {
			return err
		}
		out, err = s.users.StatsTx(ctx, tx, id, onlineIDs)
		return err
	})
	return out, serviceError(ctx, err)
}

func validateActionProofShape(control actionControl, proof actionProofs) error {
	if len(proof.parents)+len(proof.futures) > 50 || len(proof.parents) != len(proof.parentDigests) || len(proof.futures) != len(proof.futureDigests) || len(proof.futures) != len(proof.futureParents) {
		return ErrStorage
	}
	switch control.Kind {
	case "retry":
		if len(proof.parents) != 1 || len(proof.futures) != 0 || control.NodeID != 1 || control.ExpectedGeneration != 1 || control.ExpectedPeerRevision != 1 {
			return ErrStorage
		}
	case "rekey":
		if len(proof.parents) != 1 || len(proof.futures) != 1 || proof.futureParents[0] != proof.parents[0] || proof.futures[0] == proof.parents[0] || control.ExpectedGeneration == math.MaxInt64 || control.ExpectedPeerRevision == math.MaxInt64 {
			return ErrStorage
		}
	case "change", "delete", "hold":
		if len(proof.futures) != 0 {
			return ErrStorage
		}
	default:
		return ErrStorage
	}
	return nil
}
func verifyActionProof(ctx context.Context, tx pgx.Tx, control actionControl, proof actionProofs) error {
	if err := validateActionProofShape(control, proof); err != nil {
		return err
	}
	user := control.UserID
	seen := map[string]bool{}
	for i, id := range proof.parents {
		if !wire.ValidID(id) || seen[id] || len(proof.parentDigests[i]) != 32 {
			return ErrStorage
		}
		seen[id] = true
		var c wire.Command
		var digest []byte
		var owned bool
		err := tx.QueryRow(ctx, `SELECT c.id::text,c.node_id::text,c.resource_id::text,c.generation,c.revision,c.operation,c.payload,c.digest,EXISTS(SELECT 1 FROM user_accounts u JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id WHERE u.id=$2 AND b.node_id=c.node_id AND b.peer_resource_id=c.resource_id) OR c.operation='remove' AND c.state='applied' AND NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=c.node_id AND p.resource_id=c.resource_id) AND NOT EXISTS(SELECT 1 FROM user_wireguard_bindings b WHERE b.node_id=c.node_id AND b.peer_resource_id=c.resource_id) AND EXISTS(SELECT 1 FROM user_wireguard_actions a WHERE a.operation_id=$3 AND a.user_id=$2 AND c.id=ANY(a.parent_ids)) AND NOT EXISTS(SELECT 1 FROM user_wireguard_actions o WHERE o.user_id<>$2 AND c.id=ANY(o.parent_ids)) FROM sync_commands c WHERE c.id=$1`, id, user, control.OperationID).Scan(&c.ID, &c.NodeID, &c.ResourceID, &c.Generation, &c.Revision, &c.Operation, &c.Payload, &digest, &owned)
		if err != nil {
			return ErrStorage
		}
		decoded, err := wireguard.DecodePeerCommand(c)
		if err != nil || !owned || !bytes.Equal(decoded.Digest[:], digest) || !bytes.Equal(digest, proof.parentDigests[i]) {
			return ErrStorage
		}
	}
	for i, id := range proof.futures {
		if !wire.ValidID(id) || seen[id] || !contains(proof.parents, proof.futureParents[i]) || len(proof.futureDigests[i]) != 32 {
			return ErrStorage
		}
		seen[id] = true
		var c wire.Command
		var digest []byte
		var owned bool
		c.ID = id
		c.Operation = "ensure"
		c.Revision = 1
		err := tx.QueryRow(ctx, `SELECT r.node_id::text,r.resource_id::text,r.new_generation,r.ensure_payload,r.ensure_digest,EXISTS(SELECT 1 FROM user_accounts u JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id WHERE u.id=$3 AND b.node_id=r.node_id AND b.peer_resource_id=r.resource_id) FROM wireguard_rekeys r WHERE r.ensure_id=$1 AND r.operation_id=$2`, id, proof.futureParents[i], user).Scan(&c.NodeID, &c.ResourceID, &c.Generation, &c.Payload, &digest, &owned)
		if err != nil {
			return ErrStorage
		}
		decoded, err := wireguard.DecodePeerCommand(c)
		if err != nil || !owned || !bytes.Equal(decoded.Digest[:], digest) || !bytes.Equal(digest, proof.futureDigests[i]) {
			return ErrStorage
		}
	}
	if control.Kind == "rekey" {
		var matches bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_locations l JOIN wireguard_rekeys r ON r.node_id=l.node_id JOIN sync_commands c ON c.id=r.operation_id JOIN user_accounts u ON u.id=$1 JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.node_id=r.node_id AND b.peer_resource_id=r.resource_id WHERE l.id=$2 AND r.operation_id=$3 AND r.ensure_id=$4 AND c.node_id=r.node_id AND c.resource_id=r.resource_id AND c.operation='remove' AND c.generation=$5 AND c.revision=$6 AND r.old_generation=$5 AND r.old_revision=$6 AND r.new_generation=$7 AND r.new_credential_revision=r.old_credential_revision+1)`, user, control.NodeID, proof.parents[0], proof.futures[0], control.ExpectedGeneration, control.ExpectedPeerRevision+1, control.ExpectedGeneration+1).Scan(&matches)
		if err != nil || !matches {
			return ErrStorage
		}
	}
	return nil
}
func (s *Service) actionReplay(ctx context.Context, tx pgx.Tx, actor int64, request mutationRequest) (MutationResult, bool, error) {
	var stored actionControl
	var owner, user, revision int64
	var kind string
	var raw, digest []byte
	var p actionProofs
	err := tx.QueryRow(ctx, `SELECT actor_id,user_id,kind,expected_revision,control_json,control_digest,parent_ids::text[],parent_digests,future_ids::text[],future_digests,future_parents::text[] FROM user_wireguard_actions WHERE operation_id=$1`, request.control.OperationID).Scan(&owner, &user, &kind, &revision, &raw, &digest, &p.parents, &p.parentDigests, &p.futures, &p.futureDigests, &p.futureParents)
	if errors.Is(err, pgx.ErrNoRows) {
		return MutationResult{}, false, nil
	}
	if err != nil {
		return MutationResult{}, false, err
	}
	sum := sha256.Sum256(raw)
	if len(raw) > 8192 || len(digest) != 32 || !bytes.Equal(sum[:], digest) || json.Unmarshal(raw, &stored) != nil {
		return MutationResult{}, true, ErrStorage
	}
	canonical, err := encodeControl(stored)
	if err != nil || !bytes.Equal(canonical, raw) || stored.OperationID != request.control.OperationID || stored.UserID != user || stored.Kind != kind || stored.ExpectedRevision != revision {
		return MutationResult{}, true, ErrStorage
	}
	if owner != actor || !bytes.Equal(raw, request.raw) {
		return MutationResult{}, true, ErrConflict
	}
	if err = verifyActionProof(ctx, tx, stored, p); err != nil {
		return MutationResult{}, true, err
	}
	if stored.Kind == "retry" {
		if err = s.wg.VerifyProvisionHistoryTx(ctx, tx, p.parents[0]); err != nil {
			return MutationResult{}, true, ErrStorage
		}

		var valid bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_wireguard_actions a JOIN sync_commands c ON c.id=a.parent_ids[1] AND c.digest=a.parent_digests[1]
          JOIN user_locations l ON l.node_id=c.node_id AND l.is_main AND l.id=1 JOIN wireguard_operations op ON op.id=c.id AND op.kind='provision' AND op.command_proof_id=c.id
          WHERE a.operation_id=$1 AND a.kind='retry' AND a.retry_after_attempts>=1 AND a.retry_previous_error IS NOT NULL AND a.retry_previous_finish IS NOT NULL
          AND c.operation='ensure' AND c.generation=1 AND c.revision=1 AND c.attempts>=a.retry_after_attempts)`, stored.OperationID).Scan(&valid)
		if err != nil || !valid {
			return MutationResult{}, true, ErrStorage
		}
	}
	if stored.Kind == "rekey" {
		if err = s.wg.VerifyRekeyHistoryTx(ctx, tx, p.parents[0], p.futures[0]); err != nil {
			return MutationResult{}, true, ErrStorage
		}
	}
	if err = s.verifyActionCancellations(ctx, tx, stored); err != nil {
		return MutationResult{}, true, err
	}
	if err = s.verifyActionEpochClosures(ctx, tx, stored); err != nil {
		return MutationResult{}, true, err
	}
	var account users.Account
	if kind == "change" || kind == "delete" {
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_operations WHERE operation_id=$1 AND user_id=$2 AND expected_revision=$3 AND kind=$4)`, stored.OperationID, user, revision, kind).Scan(&exists); err != nil {
			return MutationResult{}, true, err
		}
		if !exists {
			return MutationResult{}, true, ErrStorage
		}
		var plan users.Plan
		if kind == "change" {
			plan, err = s.users.ChangeTx(ctx, tx, user, revision, request.change)
		} else {
			plan, err = s.users.DeleteTx(ctx, tx, user, revision, stored.OperationID)
		}
		if err != nil {
			return MutationResult{}, true, err
		}
		if !plan.Replay {
			return MutationResult{}, true, ErrStorage
		}
		account = plan.After
	} else {
		account, err = s.users.GetTx(ctx, tx, user)
		if err != nil {
			return MutationResult{}, true, err
		}
	}
	return MutationResult{account, true}, true, nil
}
func relationNodes(a, b []string) []string {
	m := map[string]bool{}
	for _, n := range a {
		m[n] = true
	}
	for _, n := range b {
		m[n] = true
	}
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

type placementSlot struct {
	node string
	peer *postgres.WGPlacement
	drop bool
}

func (s *Service) placements(ctx context.Context, tx pgx.Tx, user users.Account, nodes []string, deleting bool) (map[string][]postgres.WGPlacement, error) {
	rows, err := tx.Query(ctx, `SELECT b.node_id::text,b.peer_resource_id::text FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id WHERE b.user_resource_id=$1 AND b.is_current AND (($3 AND p.state NOT IN('retired','cancelled_retired','epoch_retired')) OR (NOT $3 AND b.node_id=ANY($2::uuid[]))) ORDER BY b.node_id,b.peer_resource_id LIMIT 101 FOR SHARE OF b`, user.ResourceID, nodes, deleting)
	if err != nil {
		return nil, err
	}
	type binding struct{ node, peer string }
	refs := []binding{}
	for rows.Next() {
		var b binding
		if err = rows.Scan(&b.node, &b.peer); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, b)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(refs) > 100 {
		return nil, ErrInvalid
	}
	out := make(map[string][]postgres.WGPlacement, len(refs))
	for _, r := range refs {
		p, err := s.wg.GetTx(ctx, tx, r.node, r.peer)
		if err != nil {
			return nil, err
		}

		out[r.node] = append(out[r.node], p)
	}
	return out, nil
}

func profileSlots(node string, peers []postgres.WGPlacement, want int) ([]placementSlot, error) {
	if want < 1 || want > 100000 {
		return nil, ErrInvalid
	}
	for _, p := range peers {
		switch p.State {
		case "active", "disabled", "cancelled_disabled", "epoch_disabled":
		default:
			return nil, ErrConflict
		}
	}
	live := append([]postgres.WGPlacement(nil), peers...)
	sort.Slice(live, func(i, j int) bool {
		return live[i].AddressIPv4.Addr().Compare(live[j].AddressIPv4.Addr()) < 0
	})
	keep := len(live)
	if keep > want {
		keep = want
	}
	out := make([]placementSlot, 0, want)
	for i := 0; i < keep; i++ {
		out = append(out, placementSlot{node: node, peer: &live[i]})
	}
	for i := want; i < len(live); i++ {
		out = append(out, placementSlot{node: node, peer: &live[i], drop: true})
	}
	for i := len(live); i < want; i++ {
		out = append(out, placementSlot{node: node})
	}
	return out, nil
}

func (s *Service) snapshot(ctx context.Context, tx pgx.Tx, current users.Account, request mutationRequest) (mutationSnapshot, error) {
	c := request.control
	if current.Deleted || current.Revision != c.ExpectedRevision {
		return mutationSnapshot{}, ErrConflict
	}
	deleting := c.Kind == "delete" || request.removeAll
	after := current.Intent
	if request.target != nil {
		after = *request.target
	}
	var err error
	if c.Kind == "change" {
		after, err = users.PreviewChange(current, request.change)
		if err != nil {
			return mutationSnapshot{}, err
		}
		if s.rejectPolicy(after.Policy, true) {
			return mutationSnapshot{}, ErrUnsupportedPolicy
		}
	}
	result := mutationSnapshot{before: current, after: after, placements: []placementIntent{}}
	if !deleting && request.target == nil && len(after.NodeIDs) < 1 {
		return mutationSnapshot{}, ErrUnsupportedPolicy
	}
	l, e := s.users.GetLocationTx(ctx, tx, 1)
	if e != nil || !l.Main {
		return mutationSnapshot{}, ErrUnsupportedPolicy
	}
	if request.deferred {
		return result, nil
	}

	policyChanged := c.ResetDuration || !sameEnforcement(withoutConnectionCap(current.Policy), withoutConnectionCap(after.Policy))
	countChanged := (c.Kind == "change" || request.target != nil) && enabled(current.Intent) && enabled(after) && current.Policy.WireGuardEnabled && after.Policy.WireGuardEnabled && wireguardProfiles(current.Policy) != wireguardProfiles(after.Policy)
	if c.Kind == "change" && enabled(current.Intent) == enabled(after) && sameStrings(current.NodeIDs, after.NodeIDs) && !countChanged && (!policyChanged || !enabled(after)) {
		return result, nil
	}
	nodes := relationNodes(current.NodeIDs, after.NodeIDs)
	if c.Kind == "rekey" {
		if s.rejectPolicy(current.Policy, true) {
			return result, ErrUnsupportedPolicy
		}
		l, err := s.users.GetLocationTx(ctx, tx, c.NodeID)
		if err != nil {
			return result, err
		}
		if !enabled(current.Intent) || !contains(current.NodeIDs, l.NodeID) {
			return result, ErrNotReady
		}
		nodes = []string{l.NodeID}
	}
	placements, err := s.placements(ctx, tx, current, nodes, deleting)
	if err != nil {
		return result, err
	}
	if deleting {
		nodes = nodes[:0]
		for node := range placements {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
	}

	closed := false
	if enabled(after) && (c.Kind == "hold" || c.Kind == "change") {
		var accessErr error
		if c.ResetDuration {
			view, err := s.accessResult(ctx, tx, current.ResourceID, after.Policy)
			closed, accessErr = view.Quota, err
		} else {
			closed, accessErr = s.accessClosed(ctx, tx, current.ResourceID, after.Policy)
		}
		if accessErr != nil {
			return result, accessErr
		}
	}
	budget := 0
	slots := make([]placementSlot, 0, len(nodes))
	for _, node := range nodes {
		peers := placements[node]
		want := wireguardProfiles(after.Policy)
		want = s.wireShare(node, after.NodeIDs, want)
		adjust := contains(after.NodeIDs, node) && enabled(after) && after.Policy.WireGuardEnabled && len(peers) > 0 && (countChanged || len(peers) != want)
		if adjust {
			if closed && want > len(peers) {
				return result, ErrConflict
			}
			if want < 1 {
				for i := range peers {
					slots = append(slots, placementSlot{node: node, peer: &peers[i], drop: true})
				}
				continue
			}
			next, slotErr := profileSlots(node, peers, want)
			if slotErr != nil {
				return result, slotErr
			}
			slots = append(slots, next...)
			continue
		}
		n := 1
		if len(peers) == 0 && enabled(after) && after.Policy.WireGuardEnabled && contains(after.NodeIDs, node) {
			n = want
		}
		if n < 1 {
			continue
		}
		if len(peers) == 0 {
			for i := 0; i < n; i++ {
				slots = append(slots, placementSlot{node: node})
			}
			continue
		}
		for i := range peers {
			slots = append(slots, placementSlot{node: node, peer: &peers[i]})
		}
	}
	for _, slot := range slots {
		node := slot.node
		exists := slot.peer != nil
		var p postgres.WGPlacement
		if exists {
			p = *slot.peer
		}
		loss := ""
		if exists {
			loss, err = s.wg.NativeEpochLossStateTx(ctx, tx, node, p.ResourceID, p.Generation)
			if err != nil {
				return result, err
			}

			if loss != "" && !enabled(current.Intent) && p.State != "epoch_disabled" && p.State != "epoch_retired" {
				var digest []byte
				err = tx.QueryRow(ctx, `SELECT digest FROM wireguard_native_epoch_losses WHERE node_id=$1 AND resource_id=$2 AND generation=$3`, node, p.ResourceID, p.Generation).Scan(&digest)
				if err != nil || len(digest) != 32 {
					return result, ErrStorage
				}
				var d [32]byte
				copy(d[:], digest)
				if _, err = s.wg.RepairNativeEpochClosureTx(ctx, tx, node, d); err != nil {
					return result, err
				}
				p, err = s.wg.GetTx(ctx, tx, node, p.ResourceID)
				if err != nil {
					return result, err
				}
			}
		}
		item := placementIntent{node: node, action: "none"}
		if exists {
			copy := p
			item.peer = p.ResourceID
			item.before = &copy
		}
		selected := contains(after.NodeIDs, node)
		wasSelected := contains(current.NodeIDs, node)
		switch {
		case exists && loss != "" && (deleting || wasSelected && !selected || selected && !enabled(after)):
			if p.State != "epoch_retired" && p.State != "retired" && p.State != "cancelled_retired" {
				if deleting || wasSelected && !selected {
					item.action = "epoch_retire"
					budget++
				} else if p.State != "epoch_disabled" {
					item.action = "epoch_suspend"
					budget++
				}
			}
		case exists && loss != "" && p.State != "epoch_disabled" && p.State != "epoch_retired" && p.State != "retired" && p.State != "cancelled_retired":
			return result, ErrNotReady
		case slot.drop && exists:
			switch p.State {
			case "active", "disabled", "cancelled_disabled":
				item.action = "remove"
				budget++
			default:
				return result, ErrConflict
			}
		case c.Kind == "rekey":
			if !exists || p.State != "active" || p.Generation != c.ExpectedGeneration || p.Revision != c.ExpectedPeerRevision {
				return result, ErrConflict
			}
			item.action = "rekey"
			budget += 2
		case c.Kind == "hold" && request.target == nil:
			if exists && enabled(current.Intent) {
				switch p.State {
				case "active":
					if closed {
						item.action = "suspend"
						budget++
					}
				case "disabled":
					if !closed {
						item.action = "resume"
						budget++
					}
				}
			}
		case deleting || wasSelected && !selected:
			if exists {
				switch p.State {
				case "pending", "active", "disabled", "cancelled_disabled":
					item.action = "remove"
					budget++
				case "removing", "retired", "cancelled_retired":
				case "disabling", "rekey_removing":
					return result, ErrConflict
				default:
					return result, ErrStorage
				}
			}
		case selected:
			if !wasSelected && exists && p.State != "retired" && p.State != "cancelled_retired" && p.State != "epoch_retired" {
				return result, ErrConflict
			}
			if enabled(after) {
				if !exists || p.State == "retired" || p.State == "cancelled_retired" || p.State == "epoch_retired" {
					item.action = "fresh"
					budget++
				} else {
					switch p.State {
					case "disabled", "cancelled_disabled", "epoch_disabled":
						if !closed {
							item.action = "resume"
							budget++
						}
					case "active", "pending":
						if policyChanged {
							if closed {
								item.action = "suspend"
							} else {
								item.action = "policy"
							}
							budget++
						}
					case "disabling":
					case "removing", "rekey_removing":
						if !enabled(current.Intent) {
							return result, ErrConflict
						}
					default:
						return result, ErrStorage
					}
				}
			} else if enabled(current.Intent) && exists {
				switch p.State {
				case "pending", "active":
					item.action = "suspend"
					budget++
				case "disabled", "cancelled_disabled", "epoch_disabled", "retired", "cancelled_retired", "epoch_retired":
				case "disabling", "removing", "rekey_removing":
				default:
					return result, ErrStorage
				}
			}
		}
		if item.action == "fresh" {
			iface, ok := s.interfaces[node]
			if !ok {
				return result, ErrUnsupportedPolicy
			}
			if _, err = s.wg.GetInterfaceTx(ctx, tx, node, iface); err != nil {
				return result, err
			}
		}
		if item.action == "resume" {
			psk, private := placementBindings(p)
			item.pskEnvelope, err = s.secrets.GetTx(ctx, tx, psk)
			if err != nil {
				return result, ErrStorage
			}
			item.privateEnvelope, err = s.secrets.GetTx(ctx, tx, private)
			if err != nil {
				return result, ErrStorage
			}
		}
		result.placements = append(result.placements, item)
	}
	if budget > 50 {
		return result, ErrInvalid
	}
	return result, nil
}
func placementBindings(p postgres.WGPlacement) (secretbox.Binding, secretbox.Binding) {
	psk := secretbox.Binding{SecretID: p.PSKRef.ID, NodeID: p.NodeID, ResourceID: p.ResourceID, Generation: p.Generation, CredentialRevision: p.CredentialRevision, Version: p.PSKRef.Version, Kind: secretbox.KindWireGuardPSK}
	private := psk
	private.SecretID = p.PrivateRef.ID
	private.Version = p.PrivateRef.Version
	private.Kind = secretbox.KindWireGuardPrivateKey
	return psk, private
}
func (s *Service) prepareMutation(ctx context.Context, snapshot *mutationSnapshot) error {
	for i := range snapshot.placements {
		if err := ctx.Err(); err != nil {
			return err
		}
		item := &snapshot.placements[i]
		var err error
		switch item.action {
		case "fresh":
			item.prepared, err = s.prepare(target{location: users.Location{NodeID: item.node}, interfaceID: s.interfaces[item.node]})
		case "suspend", "remove", "policy", "epoch_suspend", "epoch_retire":
			item.commandID, err = randomUUID()
		case "resume", "rekey":
			p := *item.before
			if p.Generation == math.MaxInt64 || p.PSKRef.Version == math.MaxInt64 || p.PrivateRef.Version == math.MaxInt64 || item.action == "rekey" && (p.CredentialRevision == math.MaxInt64 || p.Revision == math.MaxInt64) {
				return ErrConflict
			}
			var keys wireguard.ClientKeys
			if item.action == "resume" {
				psk, private := placementBindings(p)
				keys.PresharedKey, err = s.box.Open(psk, item.pskEnvelope)
				if err == nil {
					keys.PrivateKey, err = s.box.Open(private, item.privateEnvelope)
				}
				keys.PublicKey = p.PublicKey
				if err == nil {
					err = wireguard.ValidateClientKeys(keys)
				}
			} else {
				keys, err = wireguard.GenerateClientKeys()
			}
			if err != nil {
				keys.Clear()
				return ErrStorage
			}
			v := postgres.WGProvision{NodeID: p.NodeID, ResourceID: p.ResourceID, InterfaceID: p.InterfaceID, Generation: p.Generation + 1, Revision: 1, CredentialRevision: p.CredentialRevision, PublicKey: keys.PublicKey}
			if item.action == "rekey" {
				v.CredentialRevision++
			}
			v.CommandID, err = randomUUID()
			v.PSKBinding, v.PrivateBinding = placementBindings(p)
			v.PSKBinding.Generation = v.Generation
			v.PrivateBinding.Generation = v.Generation
			v.PSKBinding.CredentialRevision = v.CredentialRevision
			v.PrivateBinding.CredentialRevision = v.CredentialRevision
			v.PSKBinding.Version++
			v.PrivateBinding.Version++
			if err == nil {
				v.PSKEnvelope, err = s.box.Seal(v.PSKBinding, keys.PresharedKey)
			}
			if err == nil {
				v.PrivateEnvelope, err = s.box.Seal(v.PrivateBinding, keys.PrivateKey)
			}
			keys.Clear()
			if err == nil && item.action == "rekey" {
				item.commandID, err = randomUUID()
			}
			item.prepared = v
		}
		if err == nil && (item.action == "fresh" || item.action == "resume" || item.action == "rekey" || item.action == "policy") {
			item.meterEpoch, err = randomUUID()
		}
		if err != nil {
			return ErrStorage
		}
	}
	return nil
}
func samePlacement(a, b postgres.WGPlacement) bool {
	if a.NodeID != b.NodeID || a.ResourceID != b.ResourceID || a.InterfaceID != b.InterfaceID || a.Generation != b.Generation || a.Revision != b.Revision || a.CredentialRevision != b.CredentialRevision || a.PublicKey != b.PublicKey || a.AddressIPv4 != b.AddressIPv4 || a.PSKRef != b.PSKRef || a.PrivateRef != b.PrivateRef || a.State != b.State || a.Command.ID != b.Command.ID {
		return false
	}
	_, da, ea := wire.Canonicalize(a.Command)
	_, db, eb := wire.Canonicalize(b.Command)
	return ea == nil && eb == nil && bytes.Equal(da, db)
}
func (s *Service) recheckPlacements(ctx context.Context, tx pgx.Tx, user users.Account, snapshot mutationSnapshot) error {
	for _, item := range snapshot.placements {
		var peer string
		var err error
		if item.before == nil {
			var current int
			err = tx.QueryRow(ctx, `SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND is_current`, user.ResourceID, item.node).Scan(&current)
			if err != nil {
				return err
			}
			existing := 0
			for _, other := range snapshot.placements {
				if other.node == item.node && other.before != nil {
					existing++
				}
			}
			if current != existing {
				return ErrConflict
			}
			continue
		}
		err = tx.QueryRow(ctx, `SELECT peer_resource_id::text FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3 AND is_current FOR SHARE`, user.ResourceID, item.node, item.peer).Scan(&peer)
		if err != nil {
			return ErrConflict
		}
		if peer != item.peer {
			return ErrConflict
		}
		p, err := s.wg.GetTx(ctx, tx, item.node, peer)
		if err != nil {
			return err
		}
		if !samePlacement(p, *item.before) {
			return ErrConflict
		}
	}
	return nil
}
func addParent(proofs *actionProofs, p postgres.WGPlacement) error {
	_, digest, err := wire.Canonicalize(p.Command)
	if err != nil {
		return ErrStorage
	}
	if !contains(proofs.parents, p.Command.ID) {
		proofs.parents = append(proofs.parents, p.Command.ID)
		proofs.parentDigests = append(proofs.parentDigests, digest)
	}
	return nil
}
func (s *Service) applyPlacements(ctx context.Context, tx pgx.Tx, user users.Account, snapshot mutationSnapshot) (actionProofs, error) {
	proof := actionProofs{parents: []string{}, parentDigests: [][]byte{}, futures: []string{}, futureDigests: [][]byte{}, futureParents: []string{}}
	registrations := []postgres.CounterRegistration{}
	for _, item := range snapshot.placements {
		var p postgres.WGPlacement
		var err error
		if (item.action == "suspend" || item.action == "remove") && item.before != nil && item.before.State == "pending" && (item.before.Generation != 1 || item.before.Revision != 1) {

			var abandoned bool
			if err = tx.QueryRow(ctx, `SELECT state='dead' AND completed_lease_token IS NULL AND finished_at IS NOT NULL FROM sync_commands WHERE id=$1`, item.before.Command.ID).Scan(&abandoned); err != nil {
				return proof, ErrStorage
			}
			if !abandoned {
				return proof, ErrConflict
			}
		}
		switch item.action {
		case "none":
			continue
		case "fresh":
			if item.before != nil {
				if _, err = tx.Exec(ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3 AND is_current`, user.ResourceID, item.node, item.peer); err != nil {
					return proof, err
				}
			}
			policy, e := s.managedSnapshot(ctx, tx, user, item.prepared, nil, item.meterEpoch)
			if e != nil {
				return proof, e
			}
			p, err = s.wg.ProvisionPolicyTx(ctx, tx, item.prepared, policy)
			if err == nil {
				_, err = tx.Exec(ctx, `INSERT INTO user_wireguard_bindings(user_resource_id,node_id,peer_resource_id,is_current) VALUES($1,$2,$3,true)`, user.ResourceID, p.NodeID, p.ResourceID)
			}
		case "epoch_suspend", "epoch_retire":
			p, err = s.wg.CloseNativeEpochTx(ctx, tx, item.node, item.peer, item.commandID, item.before.Generation, item.before.Revision, item.action == "epoch_retire")
		case "suspend":
			abandoned := false
			if item.before.State == "pending" && item.before.Generation == 1 && item.before.Revision == 1 {
				if err = tx.QueryRow(ctx, `SELECT state='dead' AND lease_token IS NULL AND lease_until IS NULL AND completed_lease_token IS NULL AND finished_at IS NOT NULL FROM sync_commands WHERE id=$1`, item.before.Command.ID).Scan(&abandoned); err != nil {
					return proof, ErrStorage
				}
			}
			if item.before.State == "pending" && item.before.Generation == 1 && item.before.Revision == 1 && !abandoned {
				p, err = s.wg.CancelNeverDispatchedTx(ctx, tx, item.node, item.peer, item.commandID, item.before.Generation, item.before.Revision, false)
			} else {
				p, err = s.wg.SuspendTx(ctx, tx, item.node, item.peer, item.commandID, item.before.Generation, item.before.Revision)
			}
		case "remove":
			if item.before.State == "pending" && item.before.Generation == 1 && item.before.Revision == 1 || item.before.State == "cancelled_disabled" {
				p, err = s.wg.CancelNeverDispatchedTx(ctx, tx, item.node, item.peer, item.commandID, item.before.Generation, item.before.Revision, true)
			} else {
				p, err = s.wg.RemoveVersionTx(ctx, tx, item.node, item.peer, item.commandID, item.before.Generation, item.before.Revision)
			}
			if err == nil && (p.State == "retired" || p.State == "cancelled_retired" || p.State == "epoch_retired") {
				_, err = tx.Exec(ctx, `UPDATE user_wireguard_bindings SET is_current=false WHERE user_resource_id=$1 AND node_id=$2 AND peer_resource_id=$3 AND is_current`, user.ResourceID, item.node, item.peer)
			}
		case "policy":
			actual, e := s.wg.PolicyBindingTx(ctx, tx, item.node, item.peer)
			if e != nil {
				return proof, e
			}
			v := postgres.WGProvision{NodeID: item.node, ResourceID: item.peer, Generation: actual.Generation, CommandID: actual.Lifetime}
			policy, e := s.managedSnapshot(ctx, tx, user, v, item.before, item.meterEpoch)
			if e != nil {
				return proof, e
			}
			p, err = s.wg.UpdatePolicyTx(ctx, tx, item.commandID, item.before.Generation, item.before.Revision, actual.Revision, policy)
		case "resume":
			policy, e := s.managedSnapshot(ctx, tx, user, item.prepared, item.before, item.meterEpoch)
			if e != nil {
				return proof, e
			}
			if item.before.State == "epoch_disabled" {
				p, err = s.wg.ResumeEpochPolicyTx(ctx, tx, item.prepared, item.before.Generation, item.before.Revision, policy)
			} else {
				p, err = s.wg.ResumePolicyTx(ctx, tx, item.prepared, item.before.Generation, item.before.Revision, policy)
			}
		case "rekey":
			policy, e := s.managedSnapshot(ctx, tx, user, item.prepared, item.before, item.meterEpoch)
			if e != nil {
				return proof, e
			}
			p, err = s.wg.RekeyPolicyTx(ctx, tx, item.prepared, item.commandID, item.before.Generation, item.before.Revision, policy)
		default:
			return proof, ErrStorage
		}
		if err != nil {
			return proof, err
		}
		if err = addParent(&proof, p); err != nil {
			return proof, err
		}
		if p.State == "epoch_disabled" || p.State == "epoch_retired" {
			proof.epochClosures = append(proof.epochClosures, item.commandID)
		}
		if p.State == "cancelled_disabled" || p.State == "cancelled_retired" {
			proof.cancellations = append(proof.cancellations, item.commandID)
		}
		lifetime := ""
		if item.action == "fresh" || item.action == "resume" {
			lifetime = p.Command.ID
		}
		if item.action == "rekey" {
			var digest []byte
			err = tx.QueryRow(ctx, `SELECT ensure_digest FROM wireguard_rekeys WHERE operation_id=$1 AND ensure_id=$2 AND node_id=$3 AND resource_id=$4`, p.Command.ID, item.prepared.CommandID, p.NodeID, p.ResourceID).Scan(&digest)
			if err != nil || len(digest) != 32 {
				return proof, ErrStorage
			}
			proof.futures = append(proof.futures, item.prepared.CommandID)
			proof.futureDigests = append(proof.futureDigests, digest)
			proof.futureParents = append(proof.futureParents, p.Command.ID)
			lifetime = item.prepared.CommandID
		}
		if lifetime != "" {
			registrations = append(registrations, postgres.CounterRegistration{Binding: postgres.CounterBinding{Lifetime: lifetime, NodeID: item.node, UserID: user.ResourceID, Protocol: "wireguard"}, Baseline: accounting.Sample{Lifetime: lifetime, Sequence: 1}})
		}
	}
	if len(registrations) > 0 {
		if _, err := s.accounting.RegisterLifetimeBatchTx(ctx, tx, registrations); err != nil {
			return proof, err
		}
	}
	return proof, nil
}
func (s *Service) recordAction(ctx context.Context, tx pgx.Tx, actor int64, r mutationRequest, p actionProofs) error {
	if err := verifyActionProof(ctx, tx, r.control, p); err != nil {
		return err
	}
	if r.control.Kind == "rekey" {
		if err := s.wg.VerifyRekeyHistoryTx(ctx, tx, p.parents[0], p.futures[0]); err != nil {
			return ErrStorage
		}
	}
	sum := sha256.Sum256(r.raw)
	_, err := tx.Exec(ctx, `INSERT INTO user_wireguard_actions(operation_id,actor_id,user_id,kind,expected_revision,control_json,control_digest,parent_ids,parent_digests,future_ids,future_digests,future_parents) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, r.control.OperationID, actor, r.control.UserID, r.control.Kind, r.control.ExpectedRevision, r.raw, sum[:], p.parents, p.parentDigests, p.futures, p.futureDigests, p.futureParents)
	if err != nil {
		return err
	}
	if err = s.recordActionCancellations(ctx, tx, r.control, p.cancellations); err != nil {
		return err
	}
	return s.recordActionEpochClosures(ctx, tx, r.control, p.epochClosures)
}
func (s *Service) mutate(ctx context.Context, hash [32]byte, request mutationRequest) (MutationResult, error) {
	defer func() {
		clear(request.openVPNPassword)
		clear(request.anyConnectPassword)
		clear(request.l2tpPassword)
	}()
	var snapshot mutationSnapshot
	var replay MutationResult
	var replayed bool
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		current, err := s.users.GetTx(ctx, tx, request.control.UserID)
		if err != nil {
			return err
		}
		if request.control.Kind == "rekey" || request.control.Kind == "retry" {
			if actor.Role != "admin" {
				return ErrForbidden
			}
		} else if err = s.ownAccount(actor, current.OwnerID); err != nil {
			return err
		}
		if replay, replayed, err = s.actionReplay(ctx, tx, actor.ID, request); replayed || err != nil {
			if err != nil {
				return err
			}
			return ctx.Err()
		}
		var createCollision, orphanDomain bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_wireguard_audit WHERE operation_id=$1),EXISTS(SELECT 1 FROM user_operations WHERE operation_id=$1)`, request.control.OperationID).Scan(&createCollision, &orphanDomain); err != nil {
			return err
		}
		if createCollision {
			return ErrConflict
		}
		if orphanDomain {
			return ErrStorage
		}
		if request.control.Kind == "change" {
			pending, e := convergePending(ctx, tx, current.ID)
			if e != nil {
				return e
			}
			request.deferred = request.deferred || pending
		}
		snapshot, err = s.snapshot(ctx, tx, current, request)
		return err
	})
	if err != nil {
		return MutationResult{}, serviceError(ctx, err)
	}
	if replayed {
		return replay, nil
	}
	defer clear(snapshot.placements)
	if err = ctx.Err(); err != nil {
		return MutationResult{}, err
	}
	if err = s.prepareMutation(ctx, &snapshot); err != nil {
		return MutationResult{}, err
	}
	var result MutationResult
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		current, err := s.users.GetTx(ctx, tx, request.control.UserID)
		if err != nil {
			return err
		}
		if request.control.Kind == "rekey" || request.control.Kind == "retry" {
			if actor.Role != "admin" {
				return ErrForbidden
			}
		} else if err = s.ownAccount(actor, current.OwnerID); err != nil {
			return err
		}
		if result, replayed, err = s.actionReplay(ctx, tx, actor.ID, request); replayed || err != nil {
			if err != nil {
				return err
			}
			return ctx.Err()
		}
		if current.Deleted || current.Revision != snapshot.before.Revision || current.Revision != request.control.ExpectedRevision {
			return ErrConflict
		}
		if request.control.Kind == "change" {
			pending, e := convergePending(ctx, tx, current.ID)
			if e != nil {
				return e
			}
			if pending && !request.deferred {
				return ErrConflict
			}
		}
		if err = s.recheckPlacements(ctx, tx, current, snapshot); err != nil {
			return err
		}
		if err = s.ensureDesiredPolicy(ctx, tx, current); err != nil {
			return err
		}
		after := current
		if request.control.Kind == "change" || request.control.Kind == "delete" {
			var plan users.Plan
			use := resellerUseFrom(current, request, actor.Role == "reseller")
			if err = admitReseller(ctx, tx, use); err != nil {
				return err
			}
			if request.control.Kind == "change" {
				plan, err = s.users.ChangeTx(ctx, tx, current.ID, current.Revision, request.change)
			} else {
				var local bool
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_assignments g JOIN user_locations l ON l.node_id=g.node_id WHERE g.resource_id=$1 AND g.desired AND l.is_main)`, current.ResourceID).Scan(&local); err != nil {
					return err
				}
				plan, err = s.users.DeleteTx(ctx, tx, current.ID, current.Revision, request.control.OperationID)
				if err == nil && local {
					hasLocalProtocol := current.Policy.OpenVPNEnabled || current.Policy.AnyConnectEnabled || current.Policy.L2TPEnabled
					if !hasLocalProtocol {
						err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM openvpn_accounts WHERE user_resource_id=$1) OR EXISTS(SELECT 1 FROM ocserv_accounts WHERE user_resource_id=$1) OR EXISTS(SELECT 1 FROM l2tp_accounts WHERE user_resource_id=$1)`, current.ResourceID).Scan(&hasLocalProtocol)
					}
					if err == nil && hasLocalProtocol {
						_, err = tx.Exec(ctx, `UPDATE user_accounts SET local_revoke_pending=true WHERE id=$1 AND deleted AND erase_pending`, current.ID)
					}
				}
			}
			if err != nil {
				return err
			}
			if plan.Replay {
				return ErrStorage
			}
			after = plan.After
			if request.control.Kind == "change" {
				after, err = s.resumeRaisedVolume(ctx, tx, current, after)
				if err != nil {
					return err
				}
			}
		}
		if after.Revision != current.Revision {
			if _, err = s.saveDesiredPolicyForChange(ctx, tx, after, &current, request.control.ResetDuration); err != nil {
				return err
			}
		}
		tieredSpeedChanged := false
		if request.control.Kind == "change" {
			tieredSpeedChanged, err = s.applyUserTieredSpeedTx(ctx, tx, actor.Role, after, request.tieredSpeed, false)
			if err != nil {
				return err
			}
		}
		if err = s.ensureOpenVPNAccount(ctx, tx, after, request.openVPNPassword); err != nil {
			return err
		}
		if err = s.ensureOcservAccount(ctx, tx, after, request.anyConnectPassword); err != nil {
			return err
		}
		if err = s.ensureL2TPAccount(ctx, tx, after, request.l2tpPassword); err != nil {
			return err
		}
		if err = s.syncRemoteAssignments(ctx, tx, after.ResourceID); err != nil {
			return err
		}
		proof, err := s.applyPlacements(ctx, tx, after, snapshot)
		if err != nil {
			return err
		}
		if tieredSpeedChanged && len(snapshot.placements) == 0 && after.Active {
			if err = s.pushLocalWireGuardSpeedTx(ctx, tx, after); err != nil {
				return err
			}
		}
		if err = s.recordAction(ctx, tx, actor.ID, request, proof); err != nil {
			return err
		}
		if request.deferred {
			if err = deferConverge(ctx, tx, current); err != nil {
				return err
			}
		}
		result = MutationResult{after, false}
		return ctx.Err()
	})
	if err != nil {
		return MutationResult{}, serviceError(ctx, err)
	}
	return result, nil
}
func (s *Service) Change(ctx context.Context, hash [32]byte, op string, id, expectedRevision int64, input ChangeInput) (MutationResult, error) {
	return s.change(ctx, hash, op, id, expectedRevision, input, false)
}

func (s *Service) ChangeIfCurrent(ctx context.Context, hash [32]byte, op string, id, expectedRevision int64, input ChangeInput) (MutationResult, error) {
	return s.change(ctx, hash, op, id, expectedRevision, input, true)
}

func (s *Service) change(ctx context.Context, hash [32]byte, op string, id, expectedRevision int64, input ChangeInput, strict bool) (MutationResult, error) {
	if err := s.ready(ctx, hash); err != nil {
		return MutationResult{}, err
	}
	if !wire.ValidID(op) || !publicID(id) || expectedRevision < 1 {
		return MutationResult{}, ErrInvalid
	}

	actor, err := s.actor(ctx, hash)
	if err != nil {
		return MutationResult{}, err
	}
	if err := s.applyShopSpeed(ctx, hash, id, &input, actor.Role == "reseller"); err != nil {
		return MutationResult{}, err
	}
	if input.TieredSpeed != nil && !hasUserFields(input) {
		account, err := s.UpdateUserTieredSpeed(ctx, hash, id, *input.TieredSpeed)
		if err != nil {
			return MutationResult{}, err
		}
		return MutationResult{Account: account}, nil
	}
	revision := expectedRevision
	deadline := time.Now().Add(changeSettleWait)
	wait := 100 * time.Millisecond
	deferred := false
	for {
		request, err := s.changeRequest(ctx, op, id, revision, input)
		if err != nil {
			return MutationResult{}, err
		}
		request.deferred = deferred
		result, err := s.mutate(ctx, hash, request)
		if !errors.Is(err, ErrConflict) || errors.Is(err, ErrNameTaken) {
			return result, err
		}
		if time.Now().After(deadline) {
			if deferred {
				return result, err
			}
			deferred = true
			deadline = time.Now().Add(changeSettleWait)
		}
		next, stored, rebaseErr := s.latestRevision(ctx, op, id)
		if rebaseErr != nil || !stored && (next < revision || strict && next != expectedRevision) {
			return result, err
		}
		if next != revision || deferred && request.deferred != deferred {
			revision = next
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, ctx.Err()
		case <-timer.C:
		}
		if wait < time.Second {
			wait *= 2
		}
	}
}

var changeSettleWait = 3 * time.Second

func (s *Service) latestRevision(ctx context.Context, op string, id int64) (int64, bool, error) {
	var revision int64
	err := s.pool.QueryRow(ctx, `SELECT expected_revision FROM user_wireguard_actions WHERE operation_id=$1 AND user_id=$2 AND kind='change'`, op, id).Scan(&revision)
	if err == nil {
		return revision, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, serviceError(ctx, err)
	}
	current, err := s.users.Get(ctx, id)
	if err != nil {
		return 0, false, serviceError(ctx, err)
	}
	if current.Deleted {
		return 0, false, ErrNotFound
	}
	return current.Revision, false, nil
}

func (s *Service) EraseReady(ctx context.Context) error {
	if s == nil || s.users == nil {
		return ErrInvalid
	}
	return s.users.EraseReady(ctx)
}

func (s *Service) Delete(ctx context.Context, hash [32]byte, op string, id, expectedRevision int64) (MutationResult, error) {
	if err := s.ready(ctx, hash); err != nil {
		return MutationResult{}, err
	}
	control := actionControl{OperationID: op, Kind: "delete", UserID: id, ExpectedRevision: expectedRevision}
	raw, err := encodeControl(control)
	if err != nil {
		return MutationResult{}, err
	}
	request := mutationRequest{control: control, raw: raw}
	deadline := time.Now().Add(changeSettleWait)
	wait := 100 * time.Millisecond
	for {
		result, err := s.mutate(ctx, hash, request)
		if !errors.Is(err, ErrConflict) {
			return result, err
		}
		if current, e := s.users.Get(ctx, id); e != nil || current.Deleted || current.Revision != expectedRevision {
			return result, err
		}
		if time.Now().After(deadline) {
			if request.deferred {
				return result, err
			}
			request.deferred = true
			deadline = time.Now().Add(changeSettleWait)
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, ctx.Err()
		case <-timer.C:
		}
		if wait < time.Second {
			wait *= 2
		}
	}
}
func (s *Service) Rekey(ctx context.Context, hash [32]byte, op string, id, expectedRevision, nodeID, expectedGeneration, expectedPeerRevision int64) (MutationResult, error) {
	if err := s.ready(ctx, hash); err != nil {
		return MutationResult{}, err
	}
	control := actionControl{OperationID: op, Kind: "rekey", UserID: id, ExpectedRevision: expectedRevision, NodeID: nodeID, ExpectedGeneration: expectedGeneration, ExpectedPeerRevision: expectedPeerRevision}
	raw, err := encodeControl(control)
	if err != nil {
		return MutationResult{}, err
	}
	return s.mutate(ctx, hash, mutationRequest{control: control, raw: raw})
}
