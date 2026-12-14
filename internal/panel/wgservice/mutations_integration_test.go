package wgservice

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMutationsPGRekeyActionRequiresActualProofClasses(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	c := actionControl{OperationID: mutationOperation(200), Kind: "rekey", UserID: a.ID, ExpectedRevision: a.Revision, NodeID: 1, ExpectedGeneration: 1, ExpectedPeerRevision: 1}
	raw, err := encodeControl(c)
	if err != nil {
		t.Fatal("synthetic control failed")
	}
	digest := sha256.Sum256(raw)
	before := mutationFullSnapshot(t, f)
	_, err = f.pool.Exec(f.ctx, `INSERT INTO user_wireguard_actions(operation_id,actor_id,user_id,kind,expected_revision,control_json,control_digest,parent_ids,parent_digests,future_ids,future_digests,future_parents) VALUES($1,$2,$3,'rekey',$4,$5,$6,'{}','{}','{}','{}','{}')`, c.OperationID, f.adminID, a.ID, a.Revision, raw, digest[:])
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatal("empty rekey audit proof bypassed database constraint")
	}
	mutationUnchanged(t, f, before)
}

func TestMutationsPGRekeyControlMustMatchHistoricalProof(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	p := f.peer(t, a, wgServicePGNodeOne)
	original := mutationOperation(210)
	if _, err := f.service.Rekey(f.ctx, f.token, original, a.ID, a.Revision, 1, p.Generation, p.Revision); err != nil {
		t.Fatal("synthetic rekey for proof-binding fixture failed")
	}
	before := mutationFullSnapshot(t, f)
	for i, kind := range []string{"node", "generation", "revision"} {
		t.Run(kind, func(t *testing.T) {
			c := actionControl{OperationID: mutationOperation(211 + i), Kind: "rekey", UserID: a.ID, ExpectedRevision: a.Revision, NodeID: 1, ExpectedGeneration: p.Generation, ExpectedPeerRevision: p.Revision}
			switch kind {
			case "node":
				c.NodeID = 2
			case "generation":
				c.ExpectedGeneration++
			case "revision":
				c.ExpectedPeerRevision++
			}
			raw, err := encodeControl(c)
			if err != nil {
				t.Fatal("synthetic mismatched control failed")
			}
			digest := sha256.Sum256(raw)
			_, err = f.pool.Exec(f.ctx, `INSERT INTO user_wireguard_actions(operation_id,actor_id,user_id,kind,expected_revision,control_json,control_digest,parent_ids,parent_digests,future_ids,future_digests,future_parents) SELECT $1,actor_id,user_id,kind,expected_revision,$2,$3,parent_ids,parent_digests,future_ids,future_digests,future_parents FROM user_wireguard_actions WHERE operation_id=$4`, c.OperationID, raw, digest[:], original)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Fatal("historical rekey proof accepted different requested selectors or versions")
			}
			mutationUnchanged(t, f, before)
		})
	}
}

var mutationNativeTables = []string{"wireguard_placements", "wireguard_operations", "wireguard_rekeys", "wireguard_key_claims", "protocol_secrets", "sync_commands", "accounting_lifetimes", "accounting_user_totals", "accounting_protocol_totals", "user_wireguard_bindings"}

func mutationOperation(n int) string {
	return fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", n)
}

func mutationPGSnapshot(t *testing.T, f *wgServicePGFixture, tables []string) map[string][32]byte {
	t.Helper()
	out := make(map[string][32]byte, len(tables))
	for _, table := range tables {
		var raw []byte
		query := `SELECT COALESCE(string_agg(row_text,E'\n' ORDER BY row_text),'') FROM (SELECT xmin::text || ':' || to_jsonb(t)::text AS row_text FROM ` + table + ` t) s`
		if err := f.pool.QueryRow(f.ctx, query).Scan(&raw); err != nil {
			t.Fatal("cannot snapshot private mutation records")
		}
		out[table] = sha256.Sum256(raw)
		clear(raw)
	}
	return out
}

func mutationFullSnapshot(t *testing.T, f *wgServicePGFixture) map[string][32]byte {
	t.Helper()
	tables := append([]string{}, wgServicePGProductTables...)
	tables = append(tables, "user_wireguard_actions", "wireguard_rekeys", "wireguard_key_claims", "wireguard_cancellations", "user_wireguard_action_cancellations")
	return mutationPGSnapshot(t, f, tables)
}

func mutationUnchanged(t *testing.T, f *wgServicePGFixture, before map[string][32]byte) {
	t.Helper()
	tables := make([]string, 0, len(before))
	for table := range before {
		tables = append(tables, table)
	}
	after := mutationPGSnapshot(t, f, tables)
	for table, digest := range before {
		if after[table] != digest {
			t.Fatalf("read/replay/rejected mutation changed %s", table)
		}
	}
}

func mutationChange(t *testing.T, f *wgServicePGFixture, a users.Account, operation string, input ChangeInput) MutationResult {
	t.Helper()
	r, err := f.service.Change(f.ctx, f.token, operation, a.ID, a.Revision, input)
	if err != nil {
		t.Fatal("synthetic authenticated change failed", err)
	}
	return r
}

func mutationExport(t *testing.T, f *wgServicePGFixture, a users.Account, node int64) ExportResult {
	t.Helper()
	r, err := f.service.Export(f.ctx, f.token, a.ID, node)
	if err != nil || r.Content == "" || r.QRPayload != r.Content {
		t.Fatal("synthetic applied placement did not export")
	}
	return r
}

func mutationBaseline(t *testing.T, f *wgServicePGFixture, user users.Account, p postgres.WGPlacement) {
	t.Helper()
	var valid bool
	err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM accounting_lifetimes WHERE lifetime=$1 AND node_id=$2 AND user_id=$3 AND protocol='wireguard' AND baseline_sequence=1 AND sequence=1 AND baseline_upload_bytes=0 AND baseline_download_bytes=0 AND upload_bytes=0 AND download_bytes=0 AND NOT baseline_terminal AND NOT terminal)`, p.Command.ID, p.NodeID, user.ResourceID).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("new peer lifetime was not registered atomically at zero baseline")
	}
}

func TestMutationsPGMetadataAndNullPresenceHaveNoNativeEffects(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	originalNote := "synthetic original private note"
	input.Note = &originalNote
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	native := mutationPGSnapshot(t, f, mutationNativeTables)
	note := "synthetic changed private note"
	patch := ChangeInput{Username: users.Field[string]{Present: true, Value: "RenamedWGUser"}, Note: users.Field[*string]{Present: true, Value: &note}, Tags: users.Field[[]string]{Present: true, Value: []string{"", "same", "same"}}}
	r := mutationChange(t, f, a, mutationOperation(1), patch)
	if r.Replay || r.Account.Revision != a.Revision+1 || r.Account.Username != "RenamedWGUser" || r.Account.Note == nil || *r.Account.Note != note || len(r.Account.Tags) != 3 || r.Account.OwnerID != a.OwnerID || !r.Account.Active || !r.Account.Policy.WireGuardEnabled {
		t.Fatal("metadata change lost presence or immutable attribution")
	}
	mutationUnchanged(t, f, native)
	var control []byte
	var digestLength int
	if err := f.pool.QueryRow(f.ctx, `SELECT control_json,octet_length(control_digest) FROM user_wireguard_actions WHERE operation_id=$1`, mutationOperation(1)).Scan(&control, &digestLength); err != nil || digestLength != 32 || strings.Contains(string(control), note) || strings.Contains(string(control), originalNote) {
		t.Fatal("control ledger leaked raw note or lacked its immutable digest")
	}
	clear(control)
	cleared := mutationChange(t, f, r.Account, mutationOperation(2), ChangeInput{Note: users.Field[*string]{Present: true}, Tags: users.Field[[]string]{Present: true, Value: []string{}}}).Account
	if cleared.Note != nil || len(cleared.Tags) != 0 || cleared.Username != r.Account.Username || cleared.Revision != r.Account.Revision+1 || cleared.Policy.ConnectionMode != a.Policy.ConnectionMode {
		t.Fatal("explicit null/empty values did not clear only selected metadata")
	}
	mutationUnchanged(t, f, native)
	before := mutationFullSnapshot(t, f)
	replay, err := f.service.Change(f.ctx, f.token, mutationOperation(1), a.ID, a.Revision, patch)
	if err != nil || !replay.Replay || replay.Account.Revision != cleared.Revision || replay.Account.Note != nil {
		t.Fatal("old metadata replay did not return current state")
	}
	mutationUnchanged(t, f, before)
	conflict := patch
	conflict.Username.Value = "ConflictingWGUser"
	if _, err := f.service.Change(f.ctx, f.token, mutationOperation(1), a.ID, a.Revision, conflict); !errors.Is(err, ErrConflict) {
		t.Fatal("same control operation accepted a different patch")
	}
	mutationUnchanged(t, f, before)
}

func TestMutationsPGDisableReceiptResumePreservesClientMaterial(t *testing.T) {
	for _, kind := range []string{"account", "wireguard"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			f.complete(t, wgServicePGNodeOne)
			initial := f.peer(t, a, wgServicePGNodeOne)
			initialExport := mutationExport(t, f, a, 1)
			disable := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
			enable := ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}
			if kind == "wireguard" {
				managedOpenVPNKey(f)
				disable = ChangeInput{Policy: users.PolicyChange{WireGuardEnabled: users.Field[bool]{Present: true, Value: false}, OpenVPNEnabled: users.Field[bool]{Present: true, Value: true}}}
				enable = ChangeInput{Policy: users.PolicyChange{WireGuardEnabled: users.Field[bool]{Present: true, Value: true}}}
			}
			disabledUser := mutationChange(t, f, a, mutationOperation(10), disable).Account
			disabling := f.peer(t, a, wgServicePGNodeOne)
			if disabling.State != "disabling" || disabling.Generation != initial.Generation || disabling.PublicKey != initial.PublicKey || disabling.AddressIPv4 != initial.AddressIPv4 || disabling.PSKRef != initial.PSKRef || disabling.PrivateRef != initial.PrivateRef {
				t.Fatal("disable changed reserved client identity before its receipt")
			}
			if out, err := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(err, ErrNotReady) || out.Content != "" {
				t.Fatal("disabled desired state remained exportable")
			}
			f.complete(t, wgServicePGNodeOne)
			if p := f.peer(t, a, wgServicePGNodeOne); p.State != "disabled" {
				t.Fatal("synthetic remove receipt did not prove disabled state")
			}
			enabledUser := mutationChange(t, f, disabledUser, mutationOperation(11), enable).Account
			pending := f.peer(t, a, wgServicePGNodeOne)
			if pending.State != "pending" || pending.ResourceID != initial.ResourceID || pending.Generation != initial.Generation+1 || pending.Revision != 1 || pending.CredentialRevision != initial.CredentialRevision || pending.PublicKey != initial.PublicKey || pending.AddressIPv4 != initial.AddressIPv4 || pending.PSKRef.ID != initial.PSKRef.ID || pending.PrivateRef.ID != initial.PrivateRef.ID || pending.PSKRef.Version != initial.PSKRef.Version+1 || pending.PrivateRef.Version != initial.PrivateRef.Version+1 {
				t.Fatal("resume did not retain keys/IP with fresh generation-bound references")
			}
			mutationBaseline(t, f, enabledUser, pending)
			f.counts(t, map[string]int{"protocol_secrets": 4, "sync_commands": 3, "accounting_lifetimes": 2, "user_wireguard_bindings": 1, "user_wireguard_actions": 2})
			if out, err := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(err, ErrNotReady) || out.Content != "" {
				t.Fatal("resume exported before ensure receipt")
			}
			f.complete(t, wgServicePGNodeOne)
			if current := mutationExport(t, f, enabledUser, 1); current.Content != initialExport.Content {
				t.Fatal("resume regenerated plaintext client material")
			}
			before := mutationFullSnapshot(t, f)
			replay, err := f.service.Change(f.ctx, f.token, mutationOperation(10), a.ID, a.Revision, disable)
			if err != nil || !replay.Replay || replay.Account.Revision != enabledUser.Revision || !replay.Account.Active || !replay.Account.Policy.WireGuardEnabled {
				t.Fatal("old disable replay undid resumed desired state")
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestMutationsPGInactiveUserEnableProvisionsItsFirstPeer(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.Active = false
	a := f.create(t, input).Account
	r := mutationChange(t, f, a, mutationOperation(20), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}})
	if !r.Account.Active || r.Account.Revision != a.Revision+1 {
		t.Fatal("inactive user enable did not update desired state")
	}
	p := f.peer(t, a, wgServicePGNodeOne)
	if p.State != "pending" || p.Generation != 1 || p.ResourceID == a.ResourceID {
		t.Fatal("inactive enable did not allocate a fresh independent peer")
	}
	mutationBaseline(t, f, r.Account, p)
	f.counts(t, map[string]int{"wireguard_placements": 1, "protocol_secrets": 2, "sync_commands": 1, "accounting_lifetimes": 1, "user_wireguard_bindings": 1, "user_wireguard_actions": 1})
	f.complete(t, wgServicePGNodeOne)
	mutationExport(t, f, r.Account, 1)
}

func TestMutationsPGAssignmentReaddWaitsForRetirementAndUsesFreshPeer(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.NodeIDs = []int64{1, 2}
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	old := f.peer(t, a, wgServicePGNodeOne)
	remove := ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{2}}}
	removedUser := mutationChange(t, f, a, mutationOperation(30), remove).Account
	removing := f.peer(t, a, wgServicePGNodeOne)
	if removing.State != "removing" || removing.AddressIPv4 != old.AddressIPv4 || len(removedUser.NodeIDs) != 1 {
		t.Fatal("desired assignment removal released native reservation prematurely")
	}
	add := ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{1, 2}}}
	readd, err := f.service.Change(f.ctx, f.token, mutationOperation(31), a.ID, removedUser.Revision, add)
	if err != nil || len(readd.Account.NodeIDs) != 2 {
		t.Fatal("a re-add during an unacknowledged removal was not stored", err)
	}
	if p, err := f.wg.Get(f.ctx, wgServicePGNodeOne, old.ResourceID); err != nil || p.State != "removing" || p.AddressIPv4 != old.AddressIPv4 {
		t.Fatal("re-add overlapped a peer whose removal was unacknowledged", err)
	}
	f.complete(t, wgServicePGNodeOne)
	if err = f.service.ConvergeDeferred(f.ctx); err != nil {
		t.Fatal(err)
	}
	addedUser, err := f.service.Get(f.ctx, f.token, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	fresh := f.peer(t, a, wgServicePGNodeOne)
	if fresh.ResourceID == old.ResourceID || fresh.Generation != 1 || fresh.State != "pending" || fresh.PublicKey == old.PublicKey || fresh.PSKRef.ID == old.PSKRef.ID || fresh.PrivateRef.ID == old.PrivateRef.ID {
		t.Fatal("retired assignment did not receive a fresh peer/key lifetime")
	}
	if _, err := f.wg.Get(f.ctx, wgServicePGNodeOne, old.ResourceID); err == nil {
		t.Fatal("the retired peer's placement stayed after its removal was acknowledged")
	}
	var history bool
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*)=1 AND count(*) FILTER(WHERE peer_resource_id=$2 AND is_current)=1 FROM user_wireguard_bindings WHERE user_resource_id=$1 AND node_id=$3`, a.ResourceID, fresh.ResourceID, old.NodeID).Scan(&history); err != nil || !history {
		t.Fatal("assignment replacement lost historical/current mapping separation")
	}
	mutationBaseline(t, f, addedUser, fresh)
	f.counts(t, map[string]int{"wireguard_placements": 1, "protocol_secrets": 2, "sync_commands": 3, "accounting_lifetimes": 1, "user_wireguard_bindings": 1, "user_wireguard_actions": 3})
	before := mutationFullSnapshot(t, f)
	replay, err := f.service.Change(f.ctx, f.token, mutationOperation(30), a.ID, a.Revision, remove)
	if err != nil || !replay.Replay || replay.Account.Revision != addedUser.Revision || len(replay.Account.NodeIDs) != 2 {
		t.Fatal("old assignment removal replay undid later re-add", err)
	}
	mutationUnchanged(t, f, before)
	f.complete(t, wgServicePGNodeOne)
	mutationExport(t, f, addedUser, 1)
}

func TestMutationsPGDeleteIncludesUndesiredCurrentBindingsAndReplaysReadOnly(t *testing.T) {
	f := wgServicePGSetup(t)
	input := wgServicePGInput()
	input.NodeIDs = []int64{1, 2}
	a := f.create(t, input).Account
	f.complete(t, wgServicePGNodeOne)
	removed := mutationChange(t, f, a, mutationOperation(40), ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{2}}}).Account
	pendingRemoval := f.peer(t, a, wgServicePGNodeOne)
	if pendingRemoval.State != "removing" {
		t.Fatal("the unassigned main peer was not removing", pendingRemoval.State)
	}
	r, err := f.service.Delete(f.ctx, f.token, mutationOperation(41), a.ID, removed.Revision)
	if err != nil || r.Replay || !r.Account.Deleted || r.Account.Active || len(r.Account.NodeIDs) != 0 || r.Account.Revision != removed.Revision+1 {
		t.Fatal("delete did not commit a tombstone with removal intent", err)
	}
	if p := f.peer(t, a, wgServicePGNodeOne); p.State != "removing" || p.Command.ID != pendingRemoval.Command.ID {
		t.Fatal("delete missed/repeated an undesired current peer removal")
	}
	f.counts(t, map[string]int{"sync_commands": 2, "protocol_secrets": 2, "user_wireguard_bindings": 1, "user_wireguard_actions": 2})
	f.complete(t, wgServicePGNodeOne)
	before := mutationFullSnapshot(t, f)
	replay, err := f.service.Delete(f.ctx, f.token, mutationOperation(41), a.ID, removed.Revision)
	if err != nil || !replay.Replay || !replay.Account.Deleted || replay.Account.Revision != r.Account.Revision {
		t.Fatal("exact delete replay did not preserve its current tombstone", err)
	}
	mutationUnchanged(t, f, before)
	if out, err := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(err, ErrNotReady) || out.Content != "" {
		t.Fatal("deleted user remained exportable")
	}
}

func TestMutationsPGDeleteOrDisableDuringAnInFlightApplyIsAccepted(t *testing.T) {
	for _, kind := range []string{"delete-disabling", "delete-rekey-removing", "disable-rekey-removing"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			input := wgServicePGInput()
			input.NodeIDs = []int64{1, 2}
			a := f.create(t, input).Account
			f.complete(t, wgServicePGNodeOne)
			if kind == "delete-disabling" {
				a = mutationChange(t, f, a, mutationOperation(50), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
			} else {
				p := f.peer(t, a, wgServicePGNodeOne)
				if _, err := f.service.Rekey(f.ctx, f.token, mutationOperation(50), a.ID, a.Revision, 1, p.Generation, p.Revision); err != nil {
					t.Fatal("cannot prepare synthetic in-flight rekey", err)
				}
			}
			if kind == "disable-rekey-removing" {
				r, err := f.service.Change(f.ctx, f.token, mutationOperation(51), a.ID, a.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
				if err != nil || r.Account.Active {
					t.Fatal("a disable during an in-flight rekey was refused", err)
				}
				return
			}
			r, err := f.service.Delete(f.ctx, f.token, mutationOperation(51), a.ID, a.Revision)
			if err != nil || !r.Account.Deleted || r.Account.Active {
				t.Fatal("a delete during an in-flight apply was refused", err)
			}
		})
	}
}

func TestMutationsPGDeletePendingUserHasDurableRemovalIntent(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	pending := f.peer(t, a, wgServicePGNodeOne)
	r, err := f.service.Delete(f.ctx, f.token, mutationOperation(60), a.ID, a.Revision)
	if err != nil || !r.Account.Deleted || r.Account.Active {
		t.Fatal("pending user deletion did not persist a tombstone")
	}
	if p, err := f.wg.Get(f.ctx, wgServicePGNodeOne, pending.ResourceID); err != nil || p.State != "cancelled_retired" || p.Command.Operation != "ensure" {
		t.Fatal("pending user deletion lost its distinct never-dispatched cancellation")
	}
	before := mutationFullSnapshot(t, f)
	if replay, err := f.service.Delete(f.ctx, f.token, mutationOperation(60), a.ID, a.Revision); err != nil || !replay.Replay {
		t.Fatal("pending deletion retry was not read-only")
	}
	mutationUnchanged(t, f, before)
}

func TestMutationsPGRekeyRegistersFutureLifetimeBeforePublicationAndReplaysCurrent(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	initial := f.peer(t, a, wgServicePGNodeOne)
	initialExport := mutationExport(t, f, a, 1)
	r, err := f.service.Rekey(f.ctx, f.token, mutationOperation(70), a.ID, a.Revision, 1, initial.Generation, initial.Revision)
	if err != nil || r.Replay || r.Account.Revision != a.Revision {
		t.Fatal("rekey altered user revision or failed its initial request")
	}
	removing := f.peer(t, a, wgServicePGNodeOne)
	if removing.State != "rekey_removing" || removing.PublicKey != initial.PublicKey || removing.Generation != initial.Generation || removing.AddressIPv4 != initial.AddressIPv4 {
		t.Fatal("rekey exposed replacement identity before old remove receipt")
	}
	var parent, future, futureParent string
	var proofsValid bool
	err = f.pool.QueryRow(f.ctx, `SELECT parent_ids[1]::text,future_ids[1]::text,future_parents[1]::text,cardinality(parent_ids)=1 AND cardinality(parent_digests)=1 AND cardinality(future_ids)=1 AND cardinality(future_digests)=1 AND cardinality(future_parents)=1 AND octet_length(parent_digests[1])=32 AND octet_length(future_digests[1])=32 FROM user_wireguard_actions WHERE operation_id=$1`, mutationOperation(70)).Scan(&parent, &future, &futureParent, &proofsValid)
	if err != nil || !proofsValid || parent != removing.Command.ID || futureParent != parent || future == parent {
		t.Fatal("action ledger confused actual parent and future child identities")
	}
	var initialProof bool
	err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM sync_commands c JOIN wireguard_rekeys r ON r.operation_id=c.id JOIN accounting_lifetimes l ON l.lifetime=r.ensure_id::text WHERE c.id=$1 AND c.operation='remove' AND c.state='queued' AND r.ensure_id=$2 AND r.phase='removing' AND l.node_id=$3 AND l.user_id=$4 AND l.protocol='wireguard' AND l.baseline_sequence=1 AND l.sequence=1 AND l.upload_bytes=0 AND l.download_bytes=0 AND NOT EXISTS(SELECT 1 FROM sync_commands future WHERE future.id=r.ensure_id))`, parent, future, initial.NodeID, a.ResourceID).Scan(&initialProof)
	if err != nil || !initialProof {
		t.Fatal("future counter baseline was delayed or future command was prematurely published")
	}
	f.counts(t, map[string]int{"protocol_secrets": 4, "sync_commands": 2, "accounting_lifetimes": 2, "user_wireguard_actions": 1})
	before := mutationFullSnapshot(t, f)
	replay, err := f.service.Rekey(f.ctx, f.token, mutationOperation(70), a.ID, a.Revision, 1, initial.Generation, initial.Revision)
	if err != nil || !replay.Replay || replay.Account.Revision != a.Revision {
		t.Fatal("unknown-commit rekey retry did not use its committed control history")
	}
	mutationUnchanged(t, f, before)
	if _, err := f.service.Rekey(f.ctx, f.token, mutationOperation(70), a.ID, a.Revision, 2, initial.Generation, initial.Revision); !errors.Is(err, ErrConflict) {
		t.Fatal("rekey operation accepted a different node selector")
	}
	mutationUnchanged(t, f, before)
	f.complete(t, wgServicePGNodeOne)
	pending := f.peer(t, a, wgServicePGNodeOne)
	if pending.State != "pending" || pending.Command.ID != future || pending.ResourceID != initial.ResourceID || pending.Generation != initial.Generation+1 || pending.CredentialRevision != initial.CredentialRevision+1 || pending.PublicKey == initial.PublicKey || pending.AddressIPv4 != initial.AddressIPv4 || pending.PSKRef.Version != initial.PSKRef.Version+1 || pending.PrivateRef.Version != initial.PrivateRef.Version+1 {
		t.Fatal("old remove receipt did not release the exact prepared replacement")
	}
	mutationBaseline(t, f, a, pending)
	if out, err := f.service.Export(f.ctx, f.token, a.ID, 1); !errors.Is(err, ErrNotReady) || out.Content != "" {
		t.Fatal("rekey exported new identity before child ensure receipt")
	}
	f.complete(t, wgServicePGNodeOne)
	currentPeer := f.peer(t, a, wgServicePGNodeOne)
	var kept bool
	if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM protocol_secrets WHERE node_id=$1 AND resource_id=$2 AND version < $3)=0 AND (SELECT count(*) FROM protocol_secrets WHERE node_id=$1 AND resource_id=$2 AND ((secret_id=$4 AND version=$5) OR (secret_id=$6 AND version=$7)))=2 AND (SELECT count(*) FROM sync_commands WHERE node_id=$1 AND resource_id=$2)>1 AND (SELECT count(*) FROM wireguard_placements WHERE node_id=$1 AND resource_id=$2)=1 AND (SELECT count(*) FROM user_wireguard_bindings WHERE user_resource_id=$8 AND node_id=$1 AND peer_resource_id=$2 AND is_current)=1 AND (SELECT COALESCE(upload_bytes,0)+COALESCE(download_bytes,0) FROM accounting_user_totals WHERE user_id=$8)=0`, currentPeer.NodeID, currentPeer.ResourceID, currentPeer.PSKRef.Version, currentPeer.PSKRef.ID, currentPeer.PSKRef.Version, currentPeer.PrivateRef.ID, currentPeer.PrivateRef.Version, a.ResourceID).Scan(&kept); err != nil || !kept {
		t.Fatal("rekey left an old key version or dropped the current peer, command identity, or usage total")
	}
	if current := mutationExport(t, f, a, 1); current.Content == initialExport.Content {
		t.Fatal("rekey retained the original plaintext client identity")
	}
	later := mutationChange(t, f, a, mutationOperation(71), ChangeInput{Username: users.Field[string]{Present: true, Value: "LaterRekeyUser"}}).Account
	before = mutationFullSnapshot(t, f)
	replay, err = f.service.Rekey(f.ctx, f.token, mutationOperation(70), a.ID, a.Revision, 1, initial.Generation, initial.Revision)
	if err != nil || !replay.Replay || replay.Account.Revision != later.Revision || replay.Account.Username != later.Username {
		t.Fatal("historical rekey replay did not return later desired state")
	}
	mutationUnchanged(t, f, before)
	if _, err := f.service.Rekey(f.ctx, f.token, mutationOperation(72), a.ID, a.Revision, 1, pending.Generation, pending.Revision); !errors.Is(err, ErrConflict) {
		t.Fatal("new rekey operation bypassed stale user CAS")
	}
	mutationUnchanged(t, f, before)
	if _, err := f.service.Rekey(f.ctx, f.token, mutationOperation(73), a.ID, later.Revision, 1, initial.Generation, initial.Revision); !errors.Is(err, ErrConflict) {
		t.Fatal("new rekey operation bypassed stale peer generation/revision")
	}
	mutationUnchanged(t, f, before)
}

func TestMutationsPGActionPersistenceFailureRollsBackEveryProducer(t *testing.T) {
	for _, kind := range []string{"change", "delete", "rekey"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			f.complete(t, wgServicePGNodeOne)
			p := f.peer(t, a, wgServicePGNodeOne)
			if _, err := f.pool.Exec(f.ctx, `CREATE FUNCTION mutation_fixture_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='synthetic mutation persistence failure'; END $$; CREATE TRIGGER mutation_fixture_reject BEFORE INSERT ON user_wireguard_actions FOR EACH ROW EXECUTE FUNCTION mutation_fixture_reject()`); err != nil {
				t.Fatal("cannot install private mutation failure fixture")
			}
			before := mutationFullSnapshot(t, f)
			var err error
			switch kind {
			case "change":
				_, err = f.service.Change(f.ctx, f.token, mutationOperation(80), a.ID, a.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
			case "delete":
				_, err = f.service.Delete(f.ctx, f.token, mutationOperation(80), a.ID, a.Revision)
			case "rekey":
				_, err = f.service.Rekey(f.ctx, f.token, mutationOperation(80), a.ID, a.Revision, 1, p.Generation, p.Revision)
			}
			if err == nil {
				t.Fatal("mutation accepted an injected action-ledger failure")
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestMutationsPGRejectsInvalidNodesAndStaleCASWithoutWrites(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	cases := []struct {
		name     string
		patch    ChangeInput
		revision int64
		want     error
	}{
		{"empty-present-nodes", ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{}}}, a.Revision, ErrInvalid},
		{"unknown-node", ChangeInput{NodeIDs: users.Field[[]int64]{Present: true, Value: []int64{99}}}, a.Revision, ErrNotFound},
		{"user-cas", ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}, a.Revision + 1, ErrConflict},
	}
	before := mutationFullSnapshot(t, f)
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.service.Change(f.ctx, f.token, mutationOperation(100+i), a.ID, tc.revision, tc.patch); !errors.Is(err, tc.want) {
				t.Fatal("invalid/stale change was not rejected explicitly", err)
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestMutationsPGActionHistoryRejectsUpdateAndDeletion(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	mutationChange(t, f, a, mutationOperation(120), ChangeInput{Tags: users.Field[[]string]{Present: true, Value: []string{"audit"}}})
	before := mutationFullSnapshot(t, f)
	for _, query := range []string{`UPDATE user_wireguard_actions SET control_digest=decode(repeat('01',32),'hex')`, `DELETE FROM user_wireguard_actions`} {
		if _, err := f.pool.Exec(f.ctx, query); err == nil {
			t.Fatal("immutable control/action history accepted tampering")
		}
		mutationUnchanged(t, f, before)
	}
}

func TestMutationsPGAuthenticatedGetListPreservePublicNodeMappingAndTotals(t *testing.T) {
	f := wgServicePGSetup(t)
	first := f.create(t, wgServicePGInput()).Account
	input := wgServicePGInput()
	input.Username, input.NodeIDs = "SecondWGUser", []int64{2}
	second, err := f.service.Create(f.ctx, f.token, mutationOperation(140), input)
	if err != nil {
		t.Fatal("cannot create second synthetic list user", err)
	}
	before := mutationFullSnapshot(t, f)
	got, err := f.service.Get(f.ctx, f.token, first.ID)
	if err != nil || got.ID != first.ID || got.OwnerID != f.adminID || len(got.NodeIDs) != 1 || got.NodeIDs[0] != wgServicePGNodeOne {
		t.Fatal("authenticated Get lost desired identity/location mapping")
	}
	page, err := f.service.List(f.ctx, f.token, ListFilter{Limit: 1, Offset: 1, Search: "WG", Protocols: []string{"wireguard"}})
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Items[0].ID != second.Account.ID || page.Limit != 1 || page.Offset != 1 {
		t.Fatal("authenticated List lost stable pagination/full totals")
	}
	page, err = f.service.List(f.ctx, f.token, ListFilter{Limit: 200, NodeIDs: []int64{1}, Status: []string{"active"}})
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != first.ID {
		t.Fatal("public node filter did not map to its actual UUID")
	}
	page, err = f.service.List(f.ctx, f.token, ListFilter{Limit: 200, Search: "%"})
	if err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Fatal("list search treated literal input as a wildcard")
	}
	mutationUnchanged(t, f, before)
}

func TestMutationsPGCurrentAuthorizationProtectsMutationsAndReads(t *testing.T) {
	for _, kind := range []string{"unknown-session", "reseller"} {
		t.Run(kind, func(t *testing.T) {
			f := wgServicePGSetup(t)
			a := f.create(t, wgServicePGInput()).Account
			f.complete(t, wgServicePGNodeOne)
			p := f.peer(t, a, wgServicePGNodeOne)
			token, want := f.token, ErrUnauthorized
			switch kind {
			case "unknown-session":
				token = [32]byte{99}
			case "reseller":
				if _, err := f.pool.Exec(f.ctx, `UPDATE identity_admins SET role='reseller'`); err != nil {
					t.Fatal("cannot prepare synthetic current-role rejection")
				}
				owned := mutationFullSnapshot(t, f)
				if _, err := f.service.Get(f.ctx, f.token, a.ID); err != nil {
					t.Fatal("reseller could not read their own user")
				}
				if _, err := f.service.Rekey(f.ctx, f.token, mutationOperation(152), a.ID, a.Revision, 1, p.Generation, p.Revision); !errors.Is(err, ErrForbidden) {
					t.Fatal("reseller was treated as an administrator")
				}
				mutationUnchanged(t, f, owned)
				return
			}
			before := mutationFullSnapshot(t, f)
			_, changeErr := f.service.Change(f.ctx, token, mutationOperation(150), a.ID, a.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: false}})
			_, deleteErr := f.service.Delete(f.ctx, token, mutationOperation(151), a.ID, a.Revision)
			_, rekeyErr := f.service.Rekey(f.ctx, token, mutationOperation(152), a.ID, a.Revision, 1, p.Generation, p.Revision)
			_, getErr := f.service.Get(f.ctx, token, a.ID)
			_, listErr := f.service.List(f.ctx, token, ListFilter{Limit: 200})
			for _, err := range []error{changeErr, deleteErr, rekeyErr, getErr, listErr} {
				if !errors.Is(err, want) {
					t.Fatal("operation bypassed current session/role/management authorization")
				}
			}
			mutationUnchanged(t, f, before)
		})
	}
}

func TestMutationsPGEnableWhileDisablingIsAcceptedAndResumes(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	disabled := mutationChange(t, f, a, mutationOperation(40), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	if p := f.peer(t, a, wgServicePGNodeOne); p.State != "disabling" {
		t.Fatal("disable did not start", p.State)
	}
	enabled, err := f.service.Change(f.ctx, f.token, mutationOperation(41), a.ID, disabled.Revision, ChangeInput{Active: users.Field[bool]{Present: true, Value: true}})
	if err != nil || !enabled.Account.Active {
		t.Fatal("enable while the disable is in flight was refused", err)
	}
	f.complete(t, wgServicePGNodeOne)
	if err = f.service.EnforceAccess(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.complete(t, wgServicePGNodeOne)
	if p := f.peer(t, enabled.Account, wgServicePGNodeOne); p.State != "active" {
		t.Fatal("the latest enable was not applied", p.State)
	}
}

func TestMutationsPGDisableWhileResumeInFlightWaitsAndApplies(t *testing.T) {
	f := wgServicePGSetup(t)
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	off := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	on := ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}
	a = mutationChange(t, f, a, mutationOperation(60), off).Account
	f.complete(t, wgServicePGNodeOne)
	r, err := f.service.Change(f.ctx, f.token, mutationOperation(61), a.ID, a.Revision, on)
	if err != nil || f.peer(t, a, wgServicePGNodeOne).State != "pending" {
		t.Fatal("resume did not start", err)
	}
	done := make(chan error, 1)
	go func() {
		_, e := f.service.Change(f.ctx, f.token, mutationOperation(62), a.ID, r.Account.Revision, off)
		done <- e
	}()
	time.Sleep(400 * time.Millisecond)
	f.complete(t, wgServicePGNodeOne)
	if err = <-done; err != nil {
		t.Fatal("disable right after enable was refused", err)
	}
	f.complete(t, wgServicePGNodeOne)
	if p := f.peer(t, a, wgServicePGNodeOne); p.State != "disabled" {
		t.Fatal("the latest disable was not applied", p.State)
	}
}

func TestMutationsPGEditsWhileNodeOfflineAreStoredAndAppliedOnReturn(t *testing.T) {
	f := wgServicePGSetup(t)
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	off := ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}
	on := ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}
	a = mutationChange(t, f, a, mutationOperation(70), off).Account
	f.complete(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(71), on).Account
	if f.peer(t, a, wgServicePGNodeOne).State != "pending" {
		t.Fatal("resume did not start")
	}
	pending := func() bool {
		var ok bool
		if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_converge WHERE user_id=$1)`, a.ID).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	start := time.Now()
	r, err := f.service.Change(f.ctx, f.token, mutationOperation(72), a.ID, a.Revision, off)
	if err != nil || r.Account.Active || time.Since(start) > 3*time.Second {
		t.Fatal("disable while the node is away was refused", err, time.Since(start))
	}
	if !pending() || f.peer(t, a, wgServicePGNodeOne).State != "pending" {
		t.Fatal("the stored disable was not deferred")
	}
	r, err = f.service.Change(f.ctx, f.token, mutationOperation(73), a.ID, r.Account.Revision, on)
	if err != nil || !r.Account.Active {
		t.Fatal("enable while deferred was refused", err)
	}
	r, err = f.service.Change(f.ctx, f.token, mutationOperation(74), a.ID, a.Revision, off)
	if err != nil || r.Account.Active {
		t.Fatal("a stale disable while deferred was refused", err)
	}
	if err = convergeNow(t, f.pool, f.service); err != nil || !pending() {
		t.Fatal("the deferred change was applied before the node returned", err)
	}
	f.complete(t, wgServicePGNodeOne)
	if err = convergeNow(t, f.pool, f.service); err != nil || pending() {
		t.Fatal("the deferred change was not applied after the node returned", err)
	}
	f.complete(t, wgServicePGNodeOne)
	if p := f.peer(t, a, wgServicePGNodeOne); p.State != "disabled" {
		t.Fatal("the latest stored disable did not reach the node", p.State)
	}
	cur, err := f.service.Get(f.ctx, f.token, a.ID)
	if err != nil || cur.Active {
		t.Fatal("stored state changed", err)
	}
	r, err = f.service.Change(f.ctx, f.token, mutationOperation(75), a.ID, cur.Revision, on)
	if err != nil || pending() {
		t.Fatal("a normal edit after convergence was deferred", err)
	}
	f.complete(t, wgServicePGNodeOne)
	if p := f.peer(t, a, wgServicePGNodeOne); p.State != "active" {
		t.Fatal("resume after convergence failed", p.State)
	}
}

func TestMutationsPGDeleteWhileNodeOfflineIsStoredAndRemovedOnReturn(t *testing.T) {
	f := wgServicePGSetup(t)
	old := changeSettleWait
	changeSettleWait = 300 * time.Millisecond
	t.Cleanup(func() { changeSettleWait = old })
	a := f.create(t, wgServicePGInput()).Account
	f.complete(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(80), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	f.complete(t, wgServicePGNodeOne)
	a = mutationChange(t, f, a, mutationOperation(81), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
	before := f.peer(t, a, wgServicePGNodeOne)
	if before.State != "pending" {
		t.Fatal("resume did not start")
	}
	r, err := f.service.Delete(f.ctx, f.token, mutationOperation(82), a.ID, a.Revision)
	if err != nil || !r.Account.Deleted {
		t.Fatal("delete while the node is away was refused", err)
	}
	if err = convergeNow(t, f.pool, f.service); err != nil {
		t.Fatal(err)
	}
	if p, e := f.service.wg.Get(f.ctx, before.NodeID, before.ResourceID); e != nil || p.State != "pending" {
		t.Fatal("the deferred delete ran before the node returned", e, p.State)
	}
	f.complete(t, wgServicePGNodeOne)
	if err = convergeNow(t, f.pool, f.service); err != nil {
		t.Fatal(err)
	}
	f.complete(t, wgServicePGNodeOne)
	p, err := f.service.wg.Get(f.ctx, before.NodeID, before.ResourceID)
	if err != nil || p.State != "retired" {
		t.Fatal("the stored delete did not remove the peer after the node returned", err, p.State)
	}
	var left bool
	if err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_converge WHERE user_id=$1)`, a.ID).Scan(&left); err != nil || left {
		t.Fatal("deferred delete marker left behind", err)
	}
}
