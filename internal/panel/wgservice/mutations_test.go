package wgservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"

	wire "apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/protocols/wireguard"
	"github.com/jackc/pgx/v5"
)

type emptyRekeyActionTx struct {
	pgx.Tx
	control actionControl
}

func (t emptyRekeyActionTx) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	if !strings.Contains(sql, "FROM user_wireguard_actions WHERE") {
		panic("malformed rekey history reached account state")
	}
	return emptyRekeyActionRow{t.control}
}

type emptyRekeyActionRow struct{ control actionControl }

func (r emptyRekeyActionRow) Scan(dest ...any) error {
	raw, _ := encodeControl(r.control)
	digest := sha256.Sum256(raw)
	*dest[0].(*int64) = 1
	*dest[1].(*int64) = r.control.UserID
	*dest[2].(*string) = r.control.Kind
	*dest[3].(*int64) = r.control.ExpectedRevision
	*dest[4].(*[]byte) = raw
	*dest[5].(*[]byte) = append([]byte{}, digest[:]...)
	*dest[6].(*[]string) = []string{}
	*dest[7].(*[][]byte) = [][]byte{}
	*dest[8].(*[]string) = []string{}
	*dest[9].(*[][]byte) = [][]byte{}
	*dest[10].(*[]string) = []string{}
	return nil
}
func TestMutationsRekeyHistoryRequiresActualParentAndReservedChild(t *testing.T) {
	s := unitService(t)
	c := actionControl{OperationID: unitOperation, Kind: "rekey", UserID: 1, ExpectedRevision: 1, NodeID: 1, ExpectedGeneration: 1, ExpectedPeerRevision: 1}
	raw, err := encodeControl(c)
	if err != nil {
		t.Fatal("synthetic control failed")
	}
	if out, found, err := s.actionReplay(context.Background(), emptyRekeyActionTx{control: c}, 1, mutationRequest{control: c, raw: raw}); err != ErrStorage || !found || out.Replay {
		t.Fatal("empty historical rekey proof was accepted")
	}
}

func TestMutationsProofClassesAreKindSpecific(t *testing.T) {
	c := actionControl{OperationID: unitOperation, Kind: "rekey", UserID: 1, ExpectedRevision: 1, NodeID: 1, ExpectedGeneration: 1, ExpectedPeerRevision: 1}
	proof := actionProofs{parents: []string{unitNode}, parentDigests: [][]byte{make([]byte, 32)}, futures: []string{unitInterface}, futureDigests: [][]byte{make([]byte, 32)}, futureParents: []string{unitNode}}
	if validateActionProofShape(c, proof) != nil {
		t.Fatal("complete rekey proof shape rejected")
	}
	for name, edit := range map[string]func(*actionControl, *actionProofs){"empty": func(_ *actionControl, p *actionProofs) { *p = actionProofs{} }, "no-child": func(_ *actionControl, p *actionProofs) { p.futures = nil; p.futureDigests = nil; p.futureParents = nil }, "wrong-parent": func(_ *actionControl, p *actionProofs) { p.futureParents = []string{unitOperation} }, "overlap": func(_ *actionControl, p *actionProofs) { p.futures = []string{unitNode} }, "nonrekey-child": func(c *actionControl, _ *actionProofs) { c.Kind = "change" }, "overflow": func(c *actionControl, _ *actionProofs) { c.ExpectedPeerRevision = math.MaxInt64 }} {
		t.Run(name, func(t *testing.T) {
			control, p := c, proof
			edit(&control, &p)
			if validateActionProofShape(control, p) != ErrStorage {
				t.Fatal("incomplete or confused proof classes accepted")
			}
		})
	}
}

func unitControl() actionControl {
	sum := sha256.Sum256([]byte("control only"))
	return actionControl{OperationID: unitOperation, Kind: "change", UserID: 1, ExpectedRevision: 1, PatchDigest: hex.EncodeToString(sum[:])}
}
func TestMutationsControlIsCanonicalAndRejectsMalformedFields(t *testing.T) {
	for name, mutate := range map[string]func(*actionControl){"operation": func(c *actionControl) { c.OperationID = "bad" }, "kind": func(c *actionControl) { c.Kind = "create" }, "user": func(c *actionControl) { c.UserID = 0 }, "revision": func(c *actionControl) { c.ExpectedRevision = 0 }, "digest": func(c *actionControl) { c.PatchDigest = "raw private note" }, "irrelevant-peer": func(c *actionControl) { c.ExpectedGeneration = 1 }, "selectors-empty": func(c *actionControl) { c.NodeSelectors = users.Field[[]int64]{Present: true} }, "selectors-duplicate": func(c *actionControl) { c.NodeSelectors = users.Field[[]int64]{Present: true, Value: []int64{1, 1}} }} {
		t.Run(name, func(t *testing.T) {
			c := unitControl()
			mutate(&c)
			if _, err := encodeControl(c); err != ErrInvalid {
				t.Fatal("malformed control accepted")
			}
		})
	}
	c := unitControl()
	c.NodeSelectors = users.Field[[]int64]{Present: true, Value: []int64{2, 1}}
	first, err := encodeControl(c)
	if err != nil {
		t.Fatal("valid control rejected")
	}
	c.NodeSelectors.Value = []int64{1, 2}
	second, err := encodeControl(c)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("selector ordering changed request identity")
	}
	for _, kind := range []string{"delete", "rekey"} {
		c := actionControl{OperationID: unitOperation, Kind: kind, UserID: 1, ExpectedRevision: 1}
		if kind == "rekey" {
			c.NodeID = 1
			c.ExpectedGeneration = 1
			c.ExpectedPeerRevision = 1
		}
		if _, err := encodeControl(c); err != nil {
			t.Fatal("valid mutation control rejected")
		}
	}
}

func TestMutationsPatchControlHashesPresenceWithoutRawNote(t *testing.T) {
	s := unitService(t)
	note := "synthetic private note must not be audited"
	input := ChangeInput{Note: users.Field[*string]{Present: true, Value: &note}}
	r, err := s.changeRequest(context.Background(), unitOperation, 1, 1, input)
	if err != nil || strings.Contains(string(r.raw), note) || len(r.control.PatchDigest) != 64 {
		t.Fatal("raw note leaked or request failed canonicalization")
	}
	note = "caller mutation"
	if r.change.Note.Value == nil || *r.change.Note.Value == note {
		t.Fatal("canonical patch aliases caller note")
	}
	null, err := s.changeRequest(context.Background(), unitOperation, 1, 1, ChangeInput{Note: users.Field[*string]{Present: true}})
	if err != nil || null.control.PatchDigest == r.control.PatchDigest {
		t.Fatal("explicit null lost distinct control identity")
	}
	if _, err := s.changeRequest(context.Background(), unitOperation, 1, 1, ChangeInput{}); err != ErrInvalid {
		t.Fatal("empty patch accepted")
	}
}

func TestMutationsInvalidAndCancelledCallsBeforeStorage(t *testing.T) {
	s := unitService(t)
	ctx := context.Background()
	hash := [32]byte{1}
	for name, call := range map[string]func() error{
		"change-operation": func() error { _, err := s.Change(ctx, hash, "bad", 1, 1, ChangeInput{}); return err },
		"delete-user":      func() error { _, err := s.Delete(ctx, hash, unitOperation, 0, 1); return err },
		"delete-revision":  func() error { _, err := s.Delete(ctx, hash, unitOperation, 1, 0); return err },
		"rekey-node":       func() error { _, err := s.Rekey(ctx, hash, unitOperation, 1, 1, 0, 1, 1); return err },
		"rekey-generation": func() error { _, err := s.Rekey(ctx, hash, unitOperation, 1, 1, 1, 0, 1); return err },
		"get-user":         func() error { _, err := s.Get(ctx, hash, 0); return err },
		"list-limit":       func() error { _, err := s.List(ctx, hash, ListFilter{Limit: 201}); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err != ErrInvalid {
				t.Fatal("invalid mutation reached storage")
			}
		})
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	for _, call := range []func() error{func() error { _, err := s.Change(ctx, hash, unitOperation, 1, 1, ChangeInput{}); return err }, func() error { _, err := s.Delete(ctx, hash, unitOperation, 1, 1); return err }, func() error { _, err := s.Rekey(ctx, hash, unitOperation, 1, 1, 1, 1, 1); return err }, func() error { _, err := s.Get(ctx, hash, 1); return err }, func() error { _, err := s.List(ctx, hash, ListFilter{Limit: 1}); return err }} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled mutation touched storage")
		}
	}
}

func TestMutationsResumeResealsSameKeysAndRekeyUsesNewMaterial(t *testing.T) {
	s := unitService(t)
	v, err := s.prepare(target{location: users.Location{NodeID: unitNode}, interfaceID: unitInterface})
	if err != nil {
		t.Fatal("synthetic preparation failed")
	}
	p := postgres.WGPlacement{NodeID: unitNode, ResourceID: v.ResourceID, InterfaceID: unitInterface, Generation: 1, Revision: 2, CredentialRevision: 1, PublicKey: v.PublicKey, PSKRef: wireguard.SecretRef{ID: v.PSKBinding.SecretID, Version: 1}, PrivateRef: wireguard.SecretRef{ID: v.PrivateBinding.SecretID, Version: 1}, State: "disabled"}
	oldPSK, err := s.box.Open(v.PSKBinding, v.PSKEnvelope)
	if err != nil {
		t.Fatal("synthetic PSK failed")
	}
	defer clear(oldPSK[:])
	oldPrivate, err := s.box.Open(v.PrivateBinding, v.PrivateEnvelope)
	if err != nil {
		t.Fatal("synthetic private failed")
	}
	defer clear(oldPrivate[:])
	for _, kind := range []string{"resume", "rekey"} {
		t.Run(kind, func(t *testing.T) {
			snapshot := mutationSnapshot{placements: []placementIntent{{node: unitNode, peer: p.ResourceID, action: kind, before: &p, pskEnvelope: v.PSKEnvelope, privateEnvelope: v.PrivateEnvelope}}}
			defer clear(snapshot.placements)
			if err := s.prepareMutation(context.Background(), &snapshot); err != nil {
				t.Fatal("synthetic transition preparation failed")
			}
			next := snapshot.placements[0].prepared
			if !wire.ValidID(next.CommandID) || next.Generation != 2 || next.Revision != 1 || next.ResourceID != p.ResourceID || next.PSKBinding.SecretID != p.PSKRef.ID || next.PrivateBinding.SecretID != p.PrivateRef.ID || next.PSKBinding.Version != 2 || next.PrivateBinding.Version != 2 {
				t.Fatal("prepared lifecycle/ref binding changed")
			}
			psk, err := s.box.Open(next.PSKBinding, next.PSKEnvelope)
			if err != nil {
				t.Fatal("new bound PSK failed")
			}
			defer clear(psk[:])
			private, err := s.box.Open(next.PrivateBinding, next.PrivateEnvelope)
			if err != nil {
				t.Fatal("new bound private failed")
			}
			defer clear(private[:])
			keys := wireguard.ClientKeys{PrivateKey: private, PublicKey: next.PublicKey, PresharedKey: psk}
			defer keys.Clear()
			if wireguard.ValidateClientKeys(keys) != nil {
				t.Fatal("new public/private mismatch")
			}
			if kind == "resume" {
				if psk != oldPSK || private != oldPrivate || next.PublicKey != p.PublicKey || next.CredentialRevision != 1 {
					t.Fatal("resume regenerated client material")
				}
			} else {
				if psk == oldPSK || private == oldPrivate || next.PublicKey == p.PublicKey || next.CredentialRevision != 2 || !wire.ValidID(snapshot.placements[0].commandID) || snapshot.placements[0].commandID == next.CommandID {
					t.Fatal("rekey did not prepare independent identity and command classes")
				}
			}
		})
	}
}

func TestMutationsPreparationRejectsOverflowAndCancellation(t *testing.T) {
	s := unitService(t)
	p := postgres.WGPlacement{Generation: math.MaxInt64}
	snapshot := mutationSnapshot{placements: []placementIntent{{action: "resume", before: &p}}}
	if err := s.prepareMutation(context.Background(), &snapshot); err != ErrConflict {
		t.Fatal("generation overflow accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.prepareMutation(ctx, &snapshot); err != context.Canceled {
		t.Fatal("cancelled preparation continued")
	}
	if err := verifyActionProof(context.Background(), nil, unitControl(), actionProofs{parents: []string{unitOperation}}); err != ErrStorage {
		t.Fatal("malformed proof arrays reached database")
	}
}
